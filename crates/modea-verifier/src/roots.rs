//! Where solvent-set roots come from.

use crate::config::{hexbytes, Provenance};
use crate::service::Clock;
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use zk_pof_modea_core::signed_log::{parse_log, verify_log, Entry, ListLog, ListState, LogState, PolicyDoc};

/// What `valid_until` and [`RootSource::head_block`] count in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListClock {
    /// Block numbers of the source chain (the contract version).
    Block,
    /// Unix seconds (a signed log).
    UnixTime,
}

/// One `SolventSetOracle.SetEntry`, plus where it was read from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootRecord {
    #[serde(with = "hexbytes")]
    pub root: [u8; 32],
    #[serde(with = "hexbytes")]
    pub policy_id: [u8; 32],
    pub epoch: u64,
    #[serde(with = "hexbytes")]
    pub policy_config_hash: [u8; 32],
    pub provenance: Provenance,
    /// Last source-chain BLOCK NUMBER at which the root is valid (the
    /// contract's `validUntil`; it is not a timestamp).
    pub valid_until: u64,
    pub revoked: bool,
    /// The entry was read at a block at or beyond the accepted finality depth.
    pub finalized: bool,
    /// Chain and oracle deployment the entry was read from.
    pub chain_id: u64,
    #[serde(with = "hexbytes")]
    pub oracle: [u8; 20],
}

/// Read access to published roots.
///
/// NOT DONE — PRODUCTION IMPLEMENTATION REQUIRED: this crate ships only
/// [`StaticRootSource`]. A production implementation must read
/// `SolventSetOracle.getSetEntry(policyId, setIndex)` (and
/// `latestSetIndex`) over RPC from the configured chain and oracle address,
/// at a block at the accepted finality depth (e.g. the `finalized` tag), set
/// `finalized` accordingly, and return that same block's number from
/// [`RootSource::head_block`]. Every call must hit the chain (or a cache
/// invalidated on new finalized blocks): the verifier re-reads the entry on
/// each proof to observe revocation and expiry.
pub trait RootSource: Send + Sync {
    /// The entry for a policy epoch, if one is published.
    fn entry(&self, policy_id: &[u8; 32], epoch: u64) -> anyhow::Result<Option<RootRecord>>;
    /// The entry with the highest epoch for a policy.
    fn latest(&self, policy_id: &[u8; 32]) -> anyhow::Result<Option<RootRecord>>;
    /// Source-chain block number the entries are read at. Root expiry is
    /// `head_block > valid_until`, exactly as `verifyMembership` does with
    /// `block.number`.
    fn head_block(&self) -> anyhow::Result<u64>;
    /// Every policy this source has an entry for, in a stable order. Used
    /// only by the staff console to offer policies to pick from; a source
    /// that cannot enumerate returns nothing.
    fn policies(&self) -> anyhow::Result<Vec<[u8; 32]>> {
        Ok(Vec::new())
    }
    /// The unit of `valid_until` and `head_block`.
    fn clock(&self) -> ListClock {
        ListClock::Block
    }
    /// What a policy requires, when the source itself says. A signed log
    /// does; the static file does not.
    fn policy_doc(&self, _policy_id: &[u8; 32]) -> anyhow::Result<Option<PolicyDoc>> {
        Ok(None)
    }
}

/// Contents of a roots JSON file.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StaticRoots {
    pub head_block: u64,
    pub roots: Vec<RootRecord>,
}

/// In-memory roots, loadable from JSON. For tests and the demo binary only.
#[derive(Debug, Default)]
pub struct StaticRootSource {
    inner: RwLock<StaticRoots>,
}

impl StaticRootSource {
    pub fn new(roots: StaticRoots) -> Self {
        Self { inner: RwLock::new(roots) }
    }

    pub fn from_json_file(path: &std::path::Path) -> anyhow::Result<Self> {
        use anyhow::Context;
        let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        Ok(Self::new(serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))?))
    }

    pub fn set_head_block(&self, block: u64) {
        self.inner.write().unwrap().head_block = block;
    }

    /// Insert, or replace the entry with the same policy and epoch.
    pub fn upsert(&self, record: RootRecord) {
        let mut g = self.inner.write().unwrap();
        g.roots.retain(|r| !(r.policy_id == record.policy_id && r.epoch == record.epoch));
        g.roots.push(record);
    }

    /// Mutate one entry in place; returns false if it does not exist.
    pub fn update(&self, policy_id: &[u8; 32], epoch: u64, f: impl FnOnce(&mut RootRecord)) -> bool {
        let mut g = self.inner.write().unwrap();
        match g.roots.iter_mut().find(|r| &r.policy_id == policy_id && r.epoch == epoch) {
            Some(r) => {
                f(r);
                true
            }
            None => false,
        }
    }
}

impl RootSource for StaticRootSource {
    fn entry(&self, policy_id: &[u8; 32], epoch: u64) -> anyhow::Result<Option<RootRecord>> {
        let g = self.inner.read().unwrap();
        Ok(g.roots.iter().find(|r| &r.policy_id == policy_id && r.epoch == epoch).cloned())
    }

    fn latest(&self, policy_id: &[u8; 32]) -> anyhow::Result<Option<RootRecord>> {
        let g = self.inner.read().unwrap();
        Ok(g.roots.iter().filter(|r| &r.policy_id == policy_id).max_by_key(|r| r.epoch).cloned())
    }

    fn head_block(&self) -> anyhow::Result<u64> {
        Ok(self.inner.read().unwrap().head_block)
    }

    fn policies(&self) -> anyhow::Result<Vec<[u8; 32]>> {
        let g = self.inner.read().unwrap();
        let set: std::collections::BTreeSet<[u8; 32]> = g.roots.iter().map(|r| r.policy_id).collect();
        Ok(set.into_iter().collect())
    }
}

/// Roots from a publisher-signed log instead of a contract.
///
/// The source is still named by `(chain_id, 20-byte address)`: the address
/// is the publisher key's, where the contract version has the oracle's.
///
/// Every call reads and checks the WHOLE log again, so a withdrawal or a
/// broken log is seen on the next proof. `valid_until` is unix seconds and
/// [`RootSource::head_block`] is the service clock's "now": the expiry rule
/// `head > valid_until` is unchanged, only the unit differs.
///
/// Lists are always [`Provenance::OperatorAsserted`]: nothing in a signed
/// log proves a balance. They are reported final, since there is no chain to
/// reorganise.
///
/// A reading that no longer contains what an earlier reading held is
/// refused (the log was rewritten or cut short). That memory is per process:
/// NOT DONE — it is not kept across a restart, and two readers are never
/// compared. See `ListLog`.
pub struct SignedLogRootSource {
    log: Arc<dyn ListLog>,
    chain_id: u64,
    publisher: [u8; 20],
    clock: Arc<dyn Clock>,
    seen: Mutex<Option<LogState>>,
}

impl SignedLogRootSource {
    pub fn new(log: Arc<dyn ListLog>, chain_id: u64, publisher: [u8; 20], clock: Arc<dyn Clock>) -> Self {
        Self { log, chain_id, publisher, clock, seen: Mutex::new(None) }
    }

    /// Read, verify and compare with the last reading.
    pub fn load(&self) -> anyhow::Result<LogState> {
        let state = verify_log(&self.log.read()?, self.chain_id, &self.publisher)?;
        let mut seen = self.seen.lock().unwrap();
        if let Some(before) = seen.as_ref() {
            anyhow::ensure!(
                state.extends(before),
                "the list log no longer contains entries this service read earlier ({} then, {} now)",
                before.len,
                state.len
            );
        }
        *seen = Some(state.clone());
        Ok(state)
    }

    fn record(&self, policy_id: &[u8; 32], epoch: u64, list: &ListState) -> RootRecord {
        RootRecord {
            root: list.root,
            policy_id: *policy_id,
            epoch,
            policy_config_hash: list.policy_config_hash,
            provenance: Provenance::OperatorAsserted,
            valid_until: list.valid_until,
            revoked: list.withdrawn,
            finalized: true,
            chain_id: self.chain_id,
            oracle: self.publisher,
        }
    }
}

impl RootSource for SignedLogRootSource {
    fn entry(&self, policy_id: &[u8; 32], epoch: u64) -> anyhow::Result<Option<RootRecord>> {
        Ok(self.load()?.lists.get(&(*policy_id, epoch)).map(|l| self.record(policy_id, epoch, l)))
    }

    fn latest(&self, policy_id: &[u8; 32]) -> anyhow::Result<Option<RootRecord>> {
        Ok(self.load()?.latest(policy_id).map(|(epoch, l)| self.record(policy_id, epoch, l)))
    }

    fn head_block(&self) -> anyhow::Result<u64> {
        Ok(self.clock.now_unix())
    }

    fn policies(&self) -> anyhow::Result<Vec<[u8; 32]>> {
        let st = self.load()?;
        let set: std::collections::BTreeSet<[u8; 32]> = st.lists.keys().map(|(p, _)| *p).collect();
        Ok(set.into_iter().collect())
    }

    fn clock(&self) -> ListClock {
        ListClock::UnixTime
    }

    fn policy_doc(&self, policy_id: &[u8; 32]) -> anyhow::Result<Option<PolicyDoc>> {
        Ok(self.load()?.policies.get(policy_id).cloned())
    }
}

/// The largest log this service will download.
pub const MAX_LOG_BYTES: u64 = 16 * 1024 * 1024;

/// A publisher's log read from a web address (any static host).
///
/// The host is not trusted for what the log says: every entry is checked
/// against the publisher's key by [`SignedLogRootSource`]. The host can only
/// withhold: serve an old copy, or nothing. So this fails closed. A download
/// that fails, times out or is too large is an error, and a copy is reused
/// for at most `cache`, after which a failing host means every request is
/// refused. Serving a stale copy for longer would let whoever can block the
/// host hide a withdrawal. A cut-short copy is caught by the source, which
/// remembers what it has read.
pub struct HttpListLog {
    url: String,
    cache: Duration,
    agent: ureq::Agent,
    last: Mutex<Option<(Instant, Vec<Entry>)>>,
}

impl HttpListLog {
    pub fn new(url: &str, cache: Duration) -> anyhow::Result<Self> {
        anyhow::ensure!(
            url.starts_with("https://") || url.starts_with("http://"),
            "log_url must start with https:// (or http:// for a local address)"
        );
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(3))
            .timeout(Duration::from_secs(8))
            .redirects(0)
            // No kept-open connections: a host that closed an idle one would
            // turn the next read into a reset, and so into a refusal.
            .max_idle_connections(0)
            .build();
        Ok(Self { url: url.to_string(), cache, agent, last: Mutex::new(None) })
    }

    fn download(&self) -> anyhow::Result<Vec<Entry>> {
        let get = || self.agent.get(&self.url).set("cache-control", "no-cache").call();
        // One more try on a connection-level failure (not on an HTTP status):
        // a single dropped connection should not refuse a customer. A second
        // failure does.
        let resp = match get() {
            Err(ureq::Error::Transport(_)) => get(),
            other => other,
        }
        .map_err(|e| anyhow::anyhow!("downloading the list log failed: {e}"))?;
        anyhow::ensure!(resp.status() == 200, "the list log host answered {}", resp.status());
        let mut text = String::new();
        resp.into_reader()
            .take(MAX_LOG_BYTES + 1)
            .read_to_string(&mut text)
            .map_err(|e| anyhow::anyhow!("reading the list log failed: {e}"))?;
        anyhow::ensure!(text.len() as u64 <= MAX_LOG_BYTES, "the list log is larger than {MAX_LOG_BYTES} bytes");
        parse_log(&text)
    }
}

impl ListLog for HttpListLog {
    fn read(&self) -> anyhow::Result<Vec<Entry>> {
        // Held across the download: concurrent callers wait for one fetch
        // instead of each making their own.
        let mut last = self.last.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((at, entries)) = last.as_ref() {
            if at.elapsed() < self.cache {
                return Ok(entries.clone());
            }
        }
        *last = None;
        let entries = self.download()?;
        *last = Some((Instant::now(), entries.clone()));
        Ok(entries)
    }
}
