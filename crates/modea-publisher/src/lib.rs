//! The publisher's side of the signed-log version: no contract, no
//! transaction. The publisher holds one key and keeps one log file
//! (`zk_pof_modea_core::signed_log`), which it then puts somewhere public
//! together with each list file.
//!
//! What this tool checks and what it does not:
//!
//! - `build-list` reads each candidate's balance from an RPC endpoint the
//!   publisher chooses and keeps the ones at or above the policy's minimum.
//!   Nothing proves those balances to anyone else: a signed list is the
//!   publisher's word (`operator_asserted`).
//! - It only looks at the candidates it is given. Who is a candidate is the
//!   publisher's choice; nobody can tell from the list who was left off.

use anyhow::{anyhow, bail, ensure, Context, Result};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use zk_pof_common::solvent_set::{SolventEntry, SolventSet};
use zk_pof_modea_core::signed_log::{
    address_of_key, parse_log, render_log, verify_log, Entry, LogState, LogWriter, PolicyDoc,
};
use zk_pof_modea_core::snapshot::{self, Snapshot};

pub const USAGE: &str = "\
zkpof-publish <command> [flags]

  keygen     --key-file <file>
             Make a new publisher key (the file must not exist). Prints its address.
  address    --key-file <file>
  policy     --log <file> --key-file <file> --chain-id <n> --policy-file <json>
             Sign a policy into the log. The JSON holds policyId and the policy fields.
  build-list --log <file> --publisher <0x address> --chain-id <n> --policy-id <0x…>
             --rpc-url <url> --block <n> --candidates <file> --out <list file>
             [--prev-list <list file>]
             Read each candidate's balance at the block and write the list of those
             at or above the policy's minimum. Signs nothing. The candidates file
             has one 0x address per line; text after the address is ignored.
  list       --log <file> --key-file <file> --chain-id <n> --list-file <file>
             --valid-for-secs <n> [--block <n>]
             Sign a list file's root into the log.
  withdraw   --log <file> --key-file <file> --chain-id <n> --policy-id <0x…> --epoch <n>
  show       --log <file> --publisher <0x address> --chain-id <n>
             Check the log and print what it says.
  demo-list  --base <list file> --add <0x address> --streak <n> --out <list file>
             DEMONSTRATIONS ONLY. Copy a list and put one wallet on it without
             reading any balance, so a real wallet can be tried on a local setup.
";

struct Args<'a>(&'a [String]);

impl Args<'_> {
    fn get(&self, flag: &str) -> Option<&str> {
        self.0.iter().position(|a| a == flag).and_then(|i| self.0.get(i + 1)).map(String::as_str)
    }
    fn need(&self, flag: &str) -> Result<&str> {
        self.get(flag).ok_or_else(|| anyhow!("{flag} is required"))
    }
    fn num(&self, flag: &str) -> Result<u64> {
        self.need(flag)?.parse().with_context(|| format!("{flag} must be a whole number"))
    }
    fn path(&self, flag: &str) -> Result<PathBuf> {
        Ok(PathBuf::from(self.need(flag)?))
    }
}

fn unhex<const N: usize>(s: &str, what: &str) -> Result<[u8; N]> {
    let body = s.trim().strip_prefix("0x").ok_or_else(|| anyhow!("{what} must start with 0x"))?;
    hex::decode(body)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| anyhow!("{what} must be {N} bytes of hex"))
}

fn h(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn read_key(path: &Path) -> Result<[u8; 32]> {
    let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    hex::decode(text.trim().trim_start_matches("0x"))
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| anyhow!("{} does not hold a 32-byte hex key", path.display()))
}

/// An empty or missing file is an empty log.
fn read_log(path: &Path) -> Result<Vec<Entry>> {
    match std::fs::read_to_string(path) {
        Ok(text) => parse_log(&text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

/// Replace the log in one step, so a reader never sees half a line.
fn write_log(path: &Path, entries: &[Entry]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, render_log(entries)).with_context(|| format!("writing {}", tmp.display()))?;
    std::fs::rename(&tmp, path).with_context(|| format!("replacing {}", path.display()))
}

fn writer(a: &Args) -> Result<(PathBuf, LogWriter)> {
    let log = a.path("--log")?;
    let w = LogWriter::new(a.num("--chain-id")?, read_key(&a.path("--key-file")?)?, read_log(&log)?)
        .context("the existing log does not verify under this key and chain")?;
    Ok((log, w))
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PolicyFile {
    policy_id: String,
    #[serde(flatten)]
    policy: PolicyDocLoose,
}

/// `PolicyDoc` without `deny_unknown_fields`, which cannot be combined with
/// `flatten`. Converted straight into the strict type.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct PolicyDocLoose {
    threshold_wei: String,
    token_address: String,
    chain_id: u64,
    epoch_length_blocks: u64,
    max_block_age: u64,
    #[serde(rename = "rootTTLBlocks")]
    root_ttl_blocks: u64,
    scope: String,
    trusted_mode: bool,
    start_block: u64,
    version: u32,
}

/// The epoch a block falls in: the registry's rule,
/// `(block - startBlock) / epochLengthBlocks`.
pub fn epoch_of(policy: &PolicyDoc, block: u64) -> Result<u64> {
    ensure!(block >= policy.start_block, "block {block} is before the policy's start block {}", policy.start_block);
    Ok((block - policy.start_block) / policy.epoch_length_blocks)
}

/// The list for one check: every candidate holding at least the minimum,
/// with its streak. A wallet on the previous check's list continues its
/// streak; anyone else starts at 1. `prev` must be the list of the check
/// immediately before, or `None`.
pub fn build_set(balances: &BTreeMap<[u8; 20], Balance>, threshold: u128, prev: Option<&BTreeMap<[u8; 20], u32>>) -> SolventSet {
    let entries = balances
        .iter()
        .filter(|(_, b)| b.at_least(threshold))
        .map(|(address, _)| SolventEntry {
            address: *address,
            streak: prev.and_then(|p| p.get(address)).map_or(1, |s| s.saturating_add(1)),
        })
        .collect();
    SolventSet::from_entries(entries)
}

/// A 256-bit balance as the chain returns it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Balance(pub [u8; 32]);

impl Balance {
    pub fn at_least(&self, threshold: u128) -> bool {
        // Anything in the top 128 bits is above every u128.
        self.0[..16].iter().any(|b| *b != 0) || u128::from_be_bytes(self.0[16..].try_into().unwrap()) >= threshold
    }

    /// In the asset's smallest unit, or "more than 2^128" for the rare giant.
    pub fn decimal(&self) -> String {
        if self.0[..16].iter().any(|b| *b != 0) {
            return "more than 2^128".into();
        }
        u128::from_be_bytes(self.0[16..].try_into().unwrap()).to_string()
    }

    /// From a JSON-RPC quantity (`0x…`, any length up to 32 bytes).
    pub fn from_quantity(s: &str) -> Result<Self> {
        let body = s.strip_prefix("0x").ok_or_else(|| anyhow!("balance is not hex"))?;
        ensure!(!body.is_empty() && body.len() <= 64, "balance out of range");
        let padded = format!("{body:0>64}");
        Ok(Self(hex::decode(padded).map_err(|_| anyhow!("balance is not hex"))?.try_into().unwrap()))
    }
}

fn rpc(url: &str, method: &str, params: serde_json::Value) -> Result<String> {
    let body = serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
    let resp: serde_json::Value = ureq::post(url)
        .set("content-type", "application/json")
        .send_string(&body.to_string())
        .map_err(|e| anyhow!("RPC request failed: {e}"))?
        .into_json()
        .context("RPC returned invalid JSON")?;
    if let Some(err) = resp.get("error") {
        bail!("RPC error from {method}: {err}");
    }
    resp["result"].as_str().map(str::to_owned).ok_or_else(|| anyhow!("RPC {method} returned no result"))
}

/// Balance of `address` at `block`: the native asset when `token` is zero,
/// else the token's `balanceOf`.
pub fn read_balance(url: &str, token: &[u8; 20], address: &[u8; 20], block: u64) -> Result<Balance> {
    let tag = format!("0x{block:x}");
    if token == &[0u8; 20] {
        return Balance::from_quantity(&rpc(url, "eth_getBalance", serde_json::json!([h(address), tag]))?);
    }
    // balanceOf(address) = 0x70a08231
    let data = format!("0x70a08231{}{}", "00".repeat(12), hex::encode(address));
    let out = rpc(url, "eth_call", serde_json::json!([{ "to": h(token), "data": data }, tag]))?;
    ensure!(out.len() == 66, "balanceOf returned {} characters, expected one 32-byte word", out.len());
    Balance::from_quantity(&out)
}

fn list_streaks(bytes: &[u8]) -> Result<(Snapshot<'_>, BTreeMap<[u8; 20], u32>)> {
    let snap = Snapshot::parse(bytes)?;
    Ok((snap, (0..snap.len()).map(|i| snap.entry(i)).collect()))
}

fn describe(st: &LogState, time: u64) -> String {
    let mut out = format!("{} entries, head {}\n", st.len, h(&st.head));
    for (id, p) in &st.policies {
        let asset = if p.token_address == [0; 20] { "native asset".into() } else { format!("token {}", h(&p.token_address)) };
        out += &format!(
            "policy {}\n  at least {} of {asset} on chain {}; fingerprint {}\n",
            h(id),
            p.threshold_wei,
            p.chain_id,
            h(&p.config_hash())
        );
        for ((_, epoch), l) in st.lists.range((*id, 0)..=(*id, u64::MAX)) {
            let state = if l.withdrawn {
                "withdrawn".to_string()
            } else if time > l.valid_until {
                "expired".to_string()
            } else {
                format!("good for {} more seconds", l.valid_until - time)
            };
            out += &format!("  check {epoch}: {} wallets, root {}, {state}\n", l.member_count, h(&l.root));
        }
    }
    out
}

/// Run one command; returns what to print.
pub fn run(args: &[String]) -> Result<String> {
    let a = Args(args);
    match args.first().map(String::as_str) {
        Some("keygen") => {
            use rand::RngCore;
            let path = a.path("--key-file")?;
            let mut key = [0u8; 32];
            let address = loop {
                rand::rngs::OsRng.fill_bytes(&mut key);
                if let Ok(addr) = address_of_key(&key) {
                    break addr;
                }
            };
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            use std::io::Write;
            opts.open(&path)
                .with_context(|| format!("creating {} (it must not exist already)", path.display()))?
                .write_all(format!("{}\n", hex::encode(key)).as_bytes())?;
            Ok(format!("publisher address {}\n", h(&address)))
        }
        Some("address") => Ok(format!("{}\n", h(&address_of_key(&read_key(&a.path("--key-file")?)?)?))),
        Some("policy") => {
            let (log, mut w) = writer(&a)?;
            let file = a.path("--policy-file")?;
            let text = std::fs::read_to_string(&file).with_context(|| format!("reading {}", file.display()))?;
            let pf: PolicyFile = serde_json::from_str(&text).with_context(|| format!("parsing {}", file.display()))?;
            let p = pf.policy;
            let doc = PolicyDoc {
                threshold_wei: p.threshold_wei.parse().context("thresholdWei must be a decimal number up to 128 bits")?,
                token_address: unhex(&p.token_address, "tokenAddress")?,
                chain_id: p.chain_id,
                epoch_length_blocks: p.epoch_length_blocks,
                max_block_age: p.max_block_age,
                root_ttl_blocks: p.root_ttl_blocks,
                scope: p.scope,
                trusted_mode: p.trusted_mode,
                start_block: p.start_block,
                version: p.version,
            };
            let id: [u8; 32] = unhex(&pf.policy_id, "policyId")?;
            let fingerprint = doc.config_hash();
            w.policy(now(), id, doc)?;
            write_log(&log, &w.entries)?;
            Ok(format!("policy {} signed; fingerprint {}\n", h(&id), h(&fingerprint)))
        }
        Some("build-list") => {
            let chain_id = a.num("--chain-id")?;
            let publisher: [u8; 20] = unhex(a.need("--publisher")?, "--publisher")?;
            let st = verify_log(&read_log(&a.path("--log")?)?, chain_id, &publisher)?;
            let id: [u8; 32] = unhex(a.need("--policy-id")?, "--policy-id")?;
            let policy = st.policies.get(&id).ok_or_else(|| anyhow!("the log does not define this policy"))?;
            let block = a.num("--block")?;
            let epoch = epoch_of(policy, block)?;
            let url = a.need("--rpc-url")?;

            let got = rpc(url, "eth_chainId", serde_json::json!([]))?;
            let got = u64::from_str_radix(got.trim_start_matches("0x"), 16).context("eth_chainId is not a number")?;
            ensure!(got == policy.chain_id, "the RPC endpoint is chain {got}, the policy is for chain {}", policy.chain_id);

            let cand = a.path("--candidates")?;
            let text = std::fs::read_to_string(&cand).with_context(|| format!("reading {}", cand.display()))?;
            let mut balances = BTreeMap::new();
            for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
                // Anything after the address is a label for people.
                let address: [u8; 20] = unhex(line.split_whitespace().next().unwrap_or(line), "candidate address")?;
                balances.insert(address, read_balance(url, &policy.token_address, &address, block)?);
            }

            // One line per candidate, so the publisher sees what was read.
            let mut note = String::new();
            for (address, balance) in &balances {
                let verdict = if balance.at_least(policy.threshold_wei) { "on the list" } else { "below the minimum" };
                note += &format!("  {} holds {}: {verdict}\n", h(address), balance.decimal());
            }
            let prev_bytes = a.get("--prev-list").map(std::fs::read).transpose().context("reading --prev-list")?;
            let prev = match &prev_bytes {
                None => None,
                Some(bytes) => {
                    let (snap, streaks) = list_streaks(bytes)?;
                    ensure!(snap.policy_id == id, "--prev-list is for a different policy");
                    if epoch > 0 && snap.epoch == epoch - 1 {
                        Some(streaks)
                    } else {
                        note += &format!(
                            "note: --prev-list is check {}, not the one before check {epoch}; every streak starts again at 1\n",
                            snap.epoch
                        );
                        None
                    }
                }
            };
            let set = build_set(&balances, policy.threshold_wei, prev.as_ref());
            let out = a.path("--out")?;
            std::fs::write(&out, snapshot::encode(&id, epoch, &set)).with_context(|| format!("writing {}", out.display()))?;
            Ok(format!(
                "{note}check {epoch} at block {block}: {} of {} candidates qualify; root {}\nwrote {}\n",
                set.len(),
                balances.len(),
                h(&set.root()),
                out.display()
            ))
        }
        Some("list") => {
            let (log, mut w) = writer(&a)?;
            let file = a.path("--list-file")?;
            let bytes = std::fs::read(&file).with_context(|| format!("reading {}", file.display()))?;
            let snap = Snapshot::parse(&bytes)?;
            // The header's root is a claim; sign only what the entries hash to.
            let root = snap.root_and_path(&[0u8; 20], 0).root;
            ensure!(root == snap.claimed_root, "the list file's entries do not hash to the root in its header");
            ensure!(!snap.is_empty(), "the list is empty; an empty list is not published");
            let life = a.num("--valid-for-secs")?;
            ensure!(life > 0, "--valid-for-secs must be positive");
            let block = a.get("--block").map(|b| b.parse::<u64>()).transpose().context("--block must be a number")?;
            let at = now();
            w.list(at, snap.policy_id, snap.epoch, root, snap.len() as u32, block.unwrap_or(0), at + life)?;
            write_log(&log, &w.entries)?;
            Ok(format!("check {} signed: {} wallets, root {}, good for {life} seconds\n", snap.epoch, snap.len(), h(&root)))
        }
        Some("demo-list") => {
            let base = a.path("--base")?;
            let bytes = std::fs::read(&base).with_context(|| format!("reading {}", base.display()))?;
            let snap = Snapshot::parse(&bytes)?;
            let address: [u8; 20] = unhex(a.need("--add")?, "--add")?;
            let streak = u32::try_from(a.num("--streak")?).context("--streak is too large")?;
            ensure!(streak > 0, "--streak must be at least 1");
            let mut entries: BTreeMap<[u8; 20], u32> = (0..snap.len()).map(|i| snap.entry(i)).collect();
            entries.insert(address, streak);
            let set = SolventSet::from_entries(entries.into_iter().map(|(address, streak)| SolventEntry { address, streak }).collect());
            let out = a.path("--out")?;
            std::fs::write(&out, snapshot::encode(&snap.policy_id, snap.epoch, &set)).with_context(|| format!("writing {}", out.display()))?;
            Ok(format!("demonstration list: {} wallets, no balance was read; root {}\nwrote {}\n", set.len(), h(&set.root()), out.display()))
        }
        Some("withdraw") => {
            let (log, mut w) = writer(&a)?;
            let id: [u8; 32] = unhex(a.need("--policy-id")?, "--policy-id")?;
            let epoch = a.num("--epoch")?;
            w.withdraw(now(), id, epoch)?;
            write_log(&log, &w.entries)?;
            Ok(format!("check {epoch} withdrawn\n"))
        }
        Some("show") => {
            let publisher: [u8; 20] = unhex(a.need("--publisher")?, "--publisher")?;
            let st = verify_log(&read_log(&a.path("--log")?)?, a.num("--chain-id")?, &publisher)?;
            Ok(describe(&st, now()))
        }
        _ => Ok(USAGE.to_string()),
    }
}
