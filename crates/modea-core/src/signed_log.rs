//! Signed list log: policies and solvent-set roots published WITHOUT a chain.
//!
//! In the contract version a policy lives in `PolicyRegistry` and each list's
//! root in `SolventSetOracle`. Here the publisher signs the same facts and
//! appends them to a log. Readers trust the publisher's key instead of a
//! contract; the log's structure gives them the rest:
//!
//! - every entry is signed by the one publisher key;
//! - every entry names the digest of the entry before it, so history cannot
//!   be edited without breaking every later entry;
//! - a policy is defined once and never redefined (the registry's freeze);
//! - a list is published under the fingerprint of its policy;
//! - a withdrawal is a new entry (the oracle's `revokeRoot`).
//!
//! What a log does NOT give: proof that two readers were shown the same log.
//! A publisher can sign two different histories and show one to each reader.
//! Catching that needs a public transparency log behind [`ListLog`]; only a
//! plain file implementation exists today.
//!
//! The source of a list is still named by a 20-byte address in the
//! `ProofRequest` (`oracle`): there the contract's address, here the address
//! of the publisher's key. The request format and the circuit are unchanged.
//!
//! ## Wire format
//!
//! One JSON object per line, in order. `kind` is `policy`, `list` or
//! `withdraw`. 64-bit numbers are JSON numbers and must stay below 2^53;
//! `thresholdWei` is a decimal string. `signature` is 65 bytes `r || s || v`
//! with `v` 27 or 28 over the entry's EIP-712 digest. The EIP-712 domain is
//! `{ name: "ZK Proof of Funds List Log", version: "1", chainId }`: a
//! different name from the proof request's, so a log signature can never be
//! taken for a request signature, and no `verifyingContract`.

use crate::mode_a::{address_from_pubkey, keccak256, recover_signer, word_u64};
use anyhow::{anyhow, bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

pub const LOG_EIP712_NAME: &str = "ZK Proof of Funds List Log";
pub const LOG_EIP712_VERSION: &str = "1";

const DOMAIN_TYPE: &str = "EIP712Domain(string name,string version,uint256 chainId)";
const POLICY_TYPE: &str = "PolicyEntry(uint64 seq,bytes32 prev,uint64 signedAt,bytes32 policyId,uint256 thresholdWei,address tokenAddress,uint64 chainId,uint64 epochLengthBlocks,uint64 maxBlockAge,uint64 rootTTLBlocks,string scope,bool trustedMode,uint64 startBlock,uint32 version)";
const LIST_TYPE: &str = "ListEntry(uint64 seq,bytes32 prev,uint64 signedAt,bytes32 policyId,uint64 epoch,bytes32 root,bytes32 policyConfigHash,uint32 memberCount,uint64 blockNumber,uint64 validUntil)";
const WITHDRAW_TYPE: &str =
    "WithdrawEntry(uint64 seq,bytes32 prev,uint64 signedAt,bytes32 policyId,uint64 epoch,bytes32 root)";

/// Largest integer a JavaScript reader can hold exactly.
const MAX_SAFE: u64 = (1 << 53) - 1;

/// `0x`-prefixed hex of exactly N bytes. Stricter than the request's own
/// parser (which also takes bare hex), so that Rust and the browser accept
/// exactly the same log text.
mod hex32 {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer, const N: usize>(v: &[u8; N], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&format!("0x{}", hex::encode(v)))
    }
    pub fn deserialize<'de, D: Deserializer<'de>, const N: usize>(d: D) -> Result<[u8; N], D::Error> {
        let s = String::deserialize(d)?;
        let body = s.strip_prefix("0x").ok_or_else(|| serde::de::Error::custom("hex value must start with 0x"))?;
        hex::decode(body)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| serde::de::Error::custom(format!("expected {N} bytes of hex")))
    }
}

mod dec_u128 {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &u128, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&v.to_string())
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u128, D::Error> {
        let s = String::deserialize(d)?;
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0')) {
            return Err(serde::de::Error::custom("expected a canonical decimal string"));
        }
        s.parse().map_err(serde::de::Error::custom)
    }
}

fn word_u128(v: u128) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[16..].copy_from_slice(&v.to_be_bytes());
    w
}

fn word_addr(a: &[u8; 20]) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(a);
    w
}

fn word_bool(b: bool) -> [u8; 32] {
    word_u64(b as u64)
}

/// The fields of a policy: the same ones, with the same meaning, as
/// `PolicyRegistry.Policy`, minus `operator` and `active` (the publisher is
/// the log's signer; a list is stopped by withdrawing it).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PolicyDoc {
    /// Minimum balance, in the asset's smallest unit.
    #[serde(with = "dec_u128")]
    pub threshold_wei: u128,
    /// Zero address = the chain's native asset.
    #[serde(with = "hex32")]
    pub token_address: [u8; 20],
    /// Chain the balances are read from. Must equal the log's chain.
    pub chain_id: u64,
    pub epoch_length_blocks: u64,
    pub max_block_age: u64,
    #[serde(rename = "rootTTLBlocks")]
    pub root_ttl_blocks: u64,
    pub scope: String,
    pub trusted_mode: bool,
    pub start_block: u64,
    pub version: u32,
}

impl PolicyDoc {
    /// The policy's fingerprint: byte for byte the formula of
    /// `PolicyRegistry.configHashOf`.
    ///
    /// NOT the same value as the `policyConfigHash` stored in an on-chain
    /// `SetEntry`: the oracle hashes this together with its own settings
    /// (scope hash, balance slot, completeness flag). A signed log has no
    /// such settings, so the registry formula is the whole fingerprint.
    pub fn config_hash(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(10 * 32);
        buf.extend_from_slice(&word_u128(self.threshold_wei));
        buf.extend_from_slice(&word_addr(&self.token_address));
        buf.extend_from_slice(&word_u64(self.chain_id));
        buf.extend_from_slice(&word_u64(self.epoch_length_blocks));
        buf.extend_from_slice(&word_u64(self.max_block_age));
        buf.extend_from_slice(&word_u64(self.root_ttl_blocks));
        buf.extend_from_slice(&keccak256(self.scope.as_bytes()));
        buf.extend_from_slice(&word_bool(self.trusted_mode));
        buf.extend_from_slice(&word_u64(self.start_block));
        buf.extend_from_slice(&word_u64(self.version as u64));
        keccak256(&buf)
    }
}

/// Fields every entry carries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PolicyEntry {
    pub seq: u64,
    #[serde(with = "hex32")]
    pub prev: [u8; 32],
    pub signed_at: u64,
    #[serde(with = "hex32")]
    pub policy_id: [u8; 32],
    pub policy: PolicyDoc,
    #[serde(with = "hex32")]
    pub signature: [u8; 65],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListEntry {
    pub seq: u64,
    #[serde(with = "hex32")]
    pub prev: [u8; 32],
    pub signed_at: u64,
    #[serde(with = "hex32")]
    pub policy_id: [u8; 32],
    pub epoch: u64,
    #[serde(with = "hex32")]
    pub root: [u8; 32],
    #[serde(with = "hex32")]
    pub policy_config_hash: [u8; 32],
    pub member_count: u32,
    /// Block of the balance chain the list was built at. Informational:
    /// nothing in a signed log proves it.
    pub block_number: u64,
    /// Unix time (seconds) after which the list must not be used. A TIME,
    /// unlike the contract's `validUntil`, which is a block number.
    pub valid_until: u64,
    #[serde(with = "hex32")]
    pub signature: [u8; 65],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WithdrawEntry {
    pub seq: u64,
    #[serde(with = "hex32")]
    pub prev: [u8; 32],
    pub signed_at: u64,
    #[serde(with = "hex32")]
    pub policy_id: [u8; 32],
    pub epoch: u64,
    #[serde(with = "hex32")]
    pub root: [u8; 32],
    #[serde(with = "hex32")]
    pub signature: [u8; 65],
}

/// One line of the log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum Entry {
    Policy(PolicyEntry),
    List(ListEntry),
    Withdraw(WithdrawEntry),
}

pub fn domain_separator(chain_id: u64) -> [u8; 32] {
    let mut buf = Vec::with_capacity(4 * 32);
    buf.extend_from_slice(&keccak256(DOMAIN_TYPE.as_bytes()));
    buf.extend_from_slice(&keccak256(LOG_EIP712_NAME.as_bytes()));
    buf.extend_from_slice(&keccak256(LOG_EIP712_VERSION.as_bytes()));
    buf.extend_from_slice(&word_u64(chain_id));
    keccak256(&buf)
}

impl Entry {
    pub fn seq(&self) -> u64 {
        match self {
            Entry::Policy(e) => e.seq,
            Entry::List(e) => e.seq,
            Entry::Withdraw(e) => e.seq,
        }
    }

    pub fn prev(&self) -> &[u8; 32] {
        match self {
            Entry::Policy(e) => &e.prev,
            Entry::List(e) => &e.prev,
            Entry::Withdraw(e) => &e.prev,
        }
    }

    pub fn signed_at(&self) -> u64 {
        match self {
            Entry::Policy(e) => e.signed_at,
            Entry::List(e) => e.signed_at,
            Entry::Withdraw(e) => e.signed_at,
        }
    }

    pub fn signature(&self) -> &[u8; 65] {
        match self {
            Entry::Policy(e) => &e.signature,
            Entry::List(e) => &e.signature,
            Entry::Withdraw(e) => &e.signature,
        }
    }

    fn signature_mut(&mut self) -> &mut [u8; 65] {
        match self {
            Entry::Policy(e) => &mut e.signature,
            Entry::List(e) => &mut e.signature,
            Entry::Withdraw(e) => &mut e.signature,
        }
    }

    fn struct_hash(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(15 * 32);
        let head = |buf: &mut Vec<u8>, ty: &str, seq: u64, prev: &[u8; 32], at: u64, policy: &[u8; 32]| {
            buf.extend_from_slice(&keccak256(ty.as_bytes()));
            buf.extend_from_slice(&word_u64(seq));
            buf.extend_from_slice(prev);
            buf.extend_from_slice(&word_u64(at));
            buf.extend_from_slice(policy);
        };
        match self {
            Entry::Policy(e) => {
                head(&mut buf, POLICY_TYPE, e.seq, &e.prev, e.signed_at, &e.policy_id);
                let p = &e.policy;
                buf.extend_from_slice(&word_u128(p.threshold_wei));
                buf.extend_from_slice(&word_addr(&p.token_address));
                buf.extend_from_slice(&word_u64(p.chain_id));
                buf.extend_from_slice(&word_u64(p.epoch_length_blocks));
                buf.extend_from_slice(&word_u64(p.max_block_age));
                buf.extend_from_slice(&word_u64(p.root_ttl_blocks));
                buf.extend_from_slice(&keccak256(p.scope.as_bytes()));
                buf.extend_from_slice(&word_bool(p.trusted_mode));
                buf.extend_from_slice(&word_u64(p.start_block));
                buf.extend_from_slice(&word_u64(p.version as u64));
            }
            Entry::List(e) => {
                head(&mut buf, LIST_TYPE, e.seq, &e.prev, e.signed_at, &e.policy_id);
                buf.extend_from_slice(&word_u64(e.epoch));
                buf.extend_from_slice(&e.root);
                buf.extend_from_slice(&e.policy_config_hash);
                buf.extend_from_slice(&word_u64(e.member_count as u64));
                buf.extend_from_slice(&word_u64(e.block_number));
                buf.extend_from_slice(&word_u64(e.valid_until));
            }
            Entry::Withdraw(e) => {
                head(&mut buf, WITHDRAW_TYPE, e.seq, &e.prev, e.signed_at, &e.policy_id);
                buf.extend_from_slice(&word_u64(e.epoch));
                buf.extend_from_slice(&e.root);
            }
        }
        keccak256(&buf)
    }

    /// The EIP-712 digest the publisher signs. Also the value the next
    /// entry's `prev` must carry. The signature is not part of it.
    pub fn digest(&self, chain_id: u64) -> [u8; 32] {
        let mut buf = Vec::with_capacity(66);
        buf.extend_from_slice(&[0x19, 0x01]);
        buf.extend_from_slice(&domain_separator(chain_id));
        buf.extend_from_slice(&self.struct_hash());
        keccak256(&buf)
    }

    /// Sign with a raw key and store the signature (`v` is 27 or 28).
    pub fn sign(&mut self, secret_key: &[u8; 32], chain_id: u64) -> Result<()> {
        let digest = self.digest(chain_id);
        let sk = k256::ecdsa::SigningKey::from_slice(secret_key).map_err(|_| anyhow!("invalid secret key"))?;
        let (sig, rid) = sk.sign_prehash_recoverable(&digest).map_err(|_| anyhow!("signing failed"))?;
        let mut out = [0u8; 65];
        out[..64].copy_from_slice(&sig.to_bytes());
        out[64] = 27 + rid.to_byte();
        *self.signature_mut() = out;
        Ok(())
    }

    /// The address whose key signed this entry.
    pub fn signer(&self, chain_id: u64) -> Result<[u8; 20]> {
        let (x, y, _) = recover_signer(&self.digest(chain_id), self.signature())?;
        Ok(address_from_pubkey(&x, &y))
    }
}

/// The address of a raw secp256k1 key.
pub fn address_of_key(secret_key: &[u8; 32]) -> Result<[u8; 20]> {
    let sk = k256::ecdsa::SigningKey::from_slice(secret_key).map_err(|_| anyhow!("invalid secret key"))?;
    let enc = sk.verifying_key().to_encoded_point(false);
    let b = enc.as_bytes();
    Ok(address_from_pubkey(b[1..33].try_into().unwrap(), b[33..65].try_into().unwrap()))
}

/// Parse a log file: one JSON entry per non-empty line.
pub fn parse_log(text: &str) -> Result<Vec<Entry>> {
    text.lines()
        .enumerate()
        .filter(|(_, l)| !l.trim().is_empty())
        .map(|(i, l)| serde_json::from_str(l).with_context(|| format!("log line {}", i + 1)))
        .collect()
}

/// Render entries as a log file.
pub fn render_log(entries: &[Entry]) -> String {
    entries.iter().map(|e| serde_json::to_string(e).expect("entries serialise") + "\n").collect()
}

/// One published list, as the log leaves it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListState {
    pub root: [u8; 32],
    pub policy_config_hash: [u8; 32],
    pub member_count: u32,
    pub block_number: u64,
    /// Unix seconds.
    pub valid_until: u64,
    pub withdrawn: bool,
}

/// Everything a verified log says.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LogState {
    pub policies: BTreeMap<[u8; 32], PolicyDoc>,
    /// Keyed by (policy, epoch).
    pub lists: BTreeMap<([u8; 32], u64), ListState>,
    /// Number of entries.
    pub len: u64,
    /// Digest of the last entry; zero for an empty log.
    pub head: [u8; 32],
    /// Digest of every entry, in order. Lets a reader check that a later
    /// reading still contains what it saw before.
    pub digests: Vec<[u8; 32]>,
}

impl LogState {
    /// The list with the highest epoch for a policy.
    pub fn latest(&self, policy_id: &[u8; 32]) -> Option<(u64, &ListState)> {
        self.lists.range((*policy_id, 0)..=(*policy_id, u64::MAX)).next_back().map(|((_, e), s)| (*e, s))
    }

    /// True when `self` is `earlier` with zero or more entries added.
    pub fn extends(&self, earlier: &LogState) -> bool {
        self.digests.len() >= earlier.digests.len() && self.digests[..earlier.digests.len()] == earlier.digests[..]
    }
}

/// Check a whole log and return what it says. Every rule below is an error,
/// never a skip: one bad entry makes the whole log unusable.
///
/// 1. `seq` counts from 0 with no gaps; `prev` is the digest of the entry
///    before (zero for the first); `signedAt` never goes backwards.
/// 2. Every signature is by `publisher`.
/// 3. Numbers fit in 53 bits (a browser must read the same log).
/// 4. A policy is defined once, for this chain.
/// 5. A list names a defined policy and that policy's fingerprint, has a
///    non-zero root, and a higher epoch than the policy's previous list.
/// 6. A withdrawal names a published list by policy, epoch and root, once.
pub fn verify_log(entries: &[Entry], chain_id: u64, publisher: &[u8; 20]) -> Result<LogState> {
    let mut st = LogState::default();
    let mut last_at = 0u64;
    for (i, entry) in entries.iter().enumerate() {
        let at = |m: String| anyhow!("log entry {i}: {m}");
        ensure!(entry.seq() == i as u64, at(format!("seq is {}, expected {i}", entry.seq())));
        ensure!(entry.prev() == &st.head, at("does not follow the entry before it".into()));
        ensure!(entry.signed_at() >= last_at, at("signedAt goes backwards".into()));
        ensure!(entry.signed_at() <= MAX_SAFE, at("signedAt out of range".into()));
        last_at = entry.signed_at();
        let signer = entry.signer(chain_id).map_err(|e| at(format!("bad signature: {e}")))?;
        ensure!(&signer == publisher, at("not signed by the publisher".into()));
        match entry {
            Entry::Policy(e) => {
                let p = &e.policy;
                ensure!(p.chain_id == chain_id, at("policy is for a different chain".into()));
                for v in [p.chain_id, p.epoch_length_blocks, p.max_block_age, p.root_ttl_blocks, p.start_block] {
                    ensure!(v <= MAX_SAFE, at("policy number out of range".into()));
                }
                ensure!(p.epoch_length_blocks > 0, at("policy has a zero check length".into()));
                ensure!(!st.policies.contains_key(&e.policy_id), at("policy is already defined".into()));
                st.policies.insert(e.policy_id, p.clone());
            }
            Entry::List(e) => {
                let policy = st.policies.get(&e.policy_id).ok_or_else(|| at("list for an undefined policy".into()))?;
                ensure!(
                    e.policy_config_hash == policy.config_hash(),
                    at("list is not under its policy's fingerprint".into())
                );
                ensure!(e.root != [0u8; 32], at("zero root".into()));
                for v in [e.epoch, e.block_number, e.valid_until] {
                    ensure!(v <= MAX_SAFE, at("list number out of range".into()));
                }
                if let Some((last, _)) = st.latest(&e.policy_id) {
                    ensure!(e.epoch > last, at(format!("epoch {} does not follow epoch {last}", e.epoch)));
                }
                st.lists.insert(
                    (e.policy_id, e.epoch),
                    ListState {
                        root: e.root,
                        policy_config_hash: e.policy_config_hash,
                        member_count: e.member_count,
                        block_number: e.block_number,
                        valid_until: e.valid_until,
                        withdrawn: false,
                    },
                );
            }
            Entry::Withdraw(e) => {
                let list = st
                    .lists
                    .get_mut(&(e.policy_id, e.epoch))
                    .ok_or_else(|| at("withdrawal of a list that was never published".into()))?;
                ensure!(list.root == e.root, at("withdrawal names a different root".into()));
                ensure!(!list.withdrawn, at("list is already withdrawn".into()));
                list.withdrawn = true;
            }
        }
        st.head = entry.digest(chain_id);
        st.digests.push(st.head);
        st.len += 1;
    }
    Ok(st)
}

/// Where a log's entries are read from.
///
/// NOT DONE — the interface a real log service plugs into. The only
/// implementation is [`FileListLog`], a file the publisher writes. A file
/// proves nothing about what other readers were shown. An implementation
/// over a transparency log (signed checkpoints, inclusion and consistency
/// proofs) belongs here; [`verify_log`] and everything above it stay as they
/// are, because they only need the entries in order.
pub trait ListLog: Send + Sync {
    /// Every entry, in order, from the first.
    fn read(&self) -> Result<Vec<Entry>>;
}

/// A log kept as a JSON-lines file.
#[derive(Debug, Clone)]
pub struct FileListLog(pub PathBuf);

impl ListLog for FileListLog {
    fn read(&self) -> Result<Vec<Entry>> {
        match std::fs::read_to_string(&self.0) {
            Ok(text) => parse_log(&text),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => bail!("no log at {}", self.0.display()),
            Err(e) => Err(e).with_context(|| format!("reading {}", self.0.display())),
        }
    }
}

/// Builds entries that follow an existing log. Used by the publisher tool
/// and tests.
pub struct LogWriter {
    pub chain_id: u64,
    secret_key: [u8; 32],
    pub entries: Vec<Entry>,
    head: [u8; 32],
}

impl LogWriter {
    /// Continue `entries`, which must already verify under this key.
    pub fn new(chain_id: u64, secret_key: [u8; 32], entries: Vec<Entry>) -> Result<Self> {
        let st = verify_log(&entries, chain_id, &address_of_key(&secret_key)?)?;
        Ok(Self { chain_id, secret_key, entries, head: st.head })
    }

    pub fn publisher(&self) -> [u8; 20] {
        address_of_key(&self.secret_key).expect("checked in new")
    }

    fn push(&mut self, mut entry: Entry) -> Result<&Entry> {
        entry.sign(&self.secret_key, self.chain_id)?;
        let mut next = self.entries.clone();
        next.push(entry);
        // Never write an entry that would make the log invalid.
        let st = verify_log(&next, self.chain_id, &self.publisher())?;
        self.entries = next;
        self.head = st.head;
        Ok(self.entries.last().unwrap())
    }

    pub fn policy(&mut self, signed_at: u64, policy_id: [u8; 32], policy: PolicyDoc) -> Result<&Entry> {
        let (seq, prev) = (self.entries.len() as u64, self.head);
        self.push(Entry::Policy(PolicyEntry { seq, prev, signed_at, policy_id, policy, signature: [0; 65] }))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn list(
        &mut self,
        signed_at: u64,
        policy_id: [u8; 32],
        epoch: u64,
        root: [u8; 32],
        member_count: u32,
        block_number: u64,
        valid_until: u64,
    ) -> Result<&Entry> {
        let st = verify_log(&self.entries, self.chain_id, &self.publisher())?;
        let policy_config_hash =
            st.policies.get(&policy_id).ok_or_else(|| anyhow!("the log does not define this policy"))?.config_hash();
        let (seq, prev) = (self.entries.len() as u64, self.head);
        self.push(Entry::List(ListEntry {
            seq,
            prev,
            signed_at,
            policy_id,
            epoch,
            root,
            policy_config_hash,
            member_count,
            block_number,
            valid_until,
            signature: [0; 65],
        }))
    }

    pub fn withdraw(&mut self, signed_at: u64, policy_id: [u8; 32], epoch: u64) -> Result<&Entry> {
        let st = verify_log(&self.entries, self.chain_id, &self.publisher())?;
        let root = st.lists.get(&(policy_id, epoch)).ok_or_else(|| anyhow!("no such list in the log"))?.root;
        let (seq, prev) = (self.entries.len() as u64, self.head);
        self.push(Entry::Withdraw(WithdrawEntry { seq, prev, signed_at, policy_id, epoch, root, signature: [0; 65] }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [7; 32];
    const OTHER: [u8; 32] = [8; 32];
    const CHAIN: u64 = 1;
    const POLICY: [u8; 32] = [0x33; 32];

    fn doc() -> PolicyDoc {
        PolicyDoc {
            threshold_wei: 10_000_000_000,
            token_address: [0xa0; 20],
            chain_id: CHAIN,
            epoch_length_blocks: 7200,
            max_block_age: 256,
            root_ttl_blocks: 50400,
            scope: "usdc-10k-v1".into(),
            trusted_mode: true,
            start_block: 21_000_000,
            version: 1,
        }
    }

    fn sample() -> LogWriter {
        let mut w = LogWriter::new(CHAIN, KEY, vec![]).unwrap();
        w.policy(100, POLICY, doc()).unwrap();
        w.list(200, POLICY, 5, [0x55; 32], 3, 21_036_000, 9_000).unwrap();
        w.list(300, POLICY, 6, [0x66; 32], 4, 21_043_200, 10_000).unwrap();
        w
    }

    fn publisher() -> [u8; 20] {
        address_of_key(&KEY).unwrap()
    }

    #[test]
    fn a_written_log_verifies_and_round_trips_as_text() {
        let w = sample();
        let text = render_log(&w.entries);
        let back = parse_log(&text).unwrap();
        assert_eq!(back, w.entries);
        let st = verify_log(&back, CHAIN, &publisher()).unwrap();
        assert_eq!(st.len, 3);
        assert_eq!(st.latest(&POLICY).unwrap().0, 6);
        assert_eq!(st.lists[&(POLICY, 5)].policy_config_hash, doc().config_hash());
        assert!(matches!(w.entries[0].signature()[64], 27 | 28));
    }

    #[test]
    fn a_withdrawal_marks_only_that_list() {
        let mut w = sample();
        w.withdraw(400, POLICY, 5).unwrap();
        let st = verify_log(&w.entries, CHAIN, &publisher()).unwrap();
        assert!(st.lists[&(POLICY, 5)].withdrawn);
        assert!(!st.lists[&(POLICY, 6)].withdrawn);
        assert!(w.withdraw(500, POLICY, 5).is_err(), "withdrawn twice");
        assert!(w.withdraw(500, POLICY, 9).is_err(), "never published");
    }

    #[test]
    fn edits_reordering_and_truncation_from_the_front_are_rejected() {
        let w = sample();
        let p = publisher();
        // A changed field breaks that entry's signature.
        let mut e = w.entries.clone();
        if let Entry::List(l) = &mut e[1] {
            l.root = [0x99; 32];
        }
        assert!(verify_log(&e, CHAIN, &p).is_err());
        // Dropping the middle entry breaks the chain.
        let e = vec![w.entries[0].clone(), w.entries[2].clone()];
        assert!(verify_log(&e, CHAIN, &p).is_err());
        // Dropping the first entry too.
        assert!(verify_log(&w.entries[1..], CHAIN, &p).is_err());
        // A different chain id changes every digest.
        assert!(verify_log(&w.entries, CHAIN + 1, &p).is_err());
        // Another key's log is not this publisher's.
        assert!(verify_log(&w.entries, CHAIN, &address_of_key(&OTHER).unwrap()).is_err());
        // Truncation from the END still verifies: a reader cannot see that
        // from the log alone, only by remembering what it saw (`extends`).
        let short = verify_log(&w.entries[..2], CHAIN, &p).unwrap();
        let full = verify_log(&w.entries, CHAIN, &p).unwrap();
        assert!(full.extends(&short));
        assert!(!short.extends(&full));
    }

    #[test]
    fn the_writer_refuses_entries_that_break_a_rule() {
        let mut w = sample();
        assert!(w.policy(400, POLICY, doc()).is_err(), "policy defined twice");
        assert!(w.list(400, POLICY, 6, [1; 32], 1, 1, 1).is_err(), "epoch not increasing");
        assert!(w.list(400, POLICY, 7, [0; 32], 1, 1, 1).is_err(), "zero root");
        assert!(w.list(400, [0x44; 32], 7, [1; 32], 1, 1, 1).is_err(), "undefined policy");
        assert!(w.list(250, POLICY, 7, [1; 32], 1, 1, 1).is_err(), "time goes backwards");
        let mut other_chain = doc();
        other_chain.chain_id = 5;
        assert!(w.policy(400, [0x44; 32], other_chain).is_err(), "policy for another chain");
        assert_eq!(w.entries.len(), 3, "nothing was appended");
    }

    #[test]
    fn a_list_signed_under_the_wrong_fingerprint_is_rejected() {
        let w = sample();
        let mut e = w.entries.clone();
        let (seq, prev) = (3, e[2].digest(CHAIN));
        let mut bad = Entry::List(ListEntry {
            seq,
            prev,
            signed_at: 400,
            policy_id: POLICY,
            epoch: 7,
            root: [0x77; 32],
            policy_config_hash: [0xee; 32],
            member_count: 1,
            block_number: 1,
            valid_until: 1,
            signature: [0; 65],
        });
        bad.sign(&KEY, CHAIN).unwrap();
        e.push(bad);
        let err = verify_log(&e, CHAIN, &publisher()).unwrap_err().to_string();
        assert!(err.contains("fingerprint"), "{err}");
    }

    #[test]
    fn unknown_fields_and_non_canonical_numbers_do_not_parse() {
        let w = sample();
        let line = serde_json::to_string(&w.entries[1]).unwrap();
        assert!(parse_log(&line.replacen('{', "{\"extra\":1,", 1)).is_err());
        let policy = serde_json::to_string(&w.entries[0]).unwrap();
        assert!(parse_log(&policy.replace("\"10000000000\"", "\"010000000000\"")).is_err());
        assert!(parse_log(&policy.replace("\"10000000000\"", "10000000000")).is_err());
        // Hex must carry its 0x, as the browser's parser requires.
        assert!(parse_log(&line.replacen("\"prev\":\"0x", "\"prev\":\"", 1)).is_err());
    }

    #[test]
    fn a_log_signature_is_not_a_request_signature_domain() {
        use crate::mode_a::EIP712_NAME;
        assert_ne!(LOG_EIP712_NAME, EIP712_NAME);
    }

    /// The vector the browser's TypeScript mirror is tested against
    /// (`web-prover/src/core/signedlog.test.ts`). Signing is deterministic,
    /// so the file is stable. Regenerate with `ZKPOF_WRITE_VECTORS=1`.
    #[test]
    fn the_committed_cross_language_vector_is_current() {
        let mut w = sample();
        w.withdraw(400, POLICY, 5).unwrap();
        let st = verify_log(&w.entries, CHAIN, &publisher()).unwrap();
        let h = |b: &[u8]| format!("0x{}", hex::encode(b));
        let vector = serde_json::json!({
            "chainId": CHAIN,
            "publisher": h(&publisher()),
            "policyId": h(&POLICY),
            "configHash": h(&doc().config_hash()),
            "head": h(&st.head),
            "digests": st.digests.iter().map(|d| h(d)).collect::<Vec<_>>(),
            "log": render_log(&w.entries),
        });
        let text = serde_json::to_string_pretty(&vector).unwrap() + "\n";
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/signed-log-vector.json");
        if std::env::var_os("ZKPOF_WRITE_VECTORS").is_some() {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, &text).unwrap();
        }
        let on_disk = std::fs::read_to_string(&path).expect("vector file missing; run with ZKPOF_WRITE_VECTORS=1");
        assert_eq!(on_disk, text, "the committed vector is stale; regenerate and re-run the TypeScript tests");
    }
}
