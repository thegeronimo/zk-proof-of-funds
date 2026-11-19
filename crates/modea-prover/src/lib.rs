//! Standalone desktop prover for Mode A membership proofs.
//!
//! This is deliberately **not** the relying party's software. Running a
//! prover locally is not enough for privacy: if the bank ships the prover,
//! the bank can read the wallet address before any proof exists. This crate
//! takes a public `ProofRequest` in and gives back only a proof and the
//! public values. Its boundary rules:
//!
//! * Nothing derived from the wallet — address, public key, signature,
//!   Merkle path, exact streak — is written to the output, to logs, or to
//!   the network. Witness files live in a private scratch directory that is
//!   deleted before proving returns.
//! * The only network requests are (a) one download of the *whole* set
//!   snapshot and (b) optionally reading the published root from an RPC
//!   endpoint the user chooses. Neither contains anything address-specific.
//! * Before signing, the user is shown the policy, the relying party, the
//!   expiry and exactly what will be disclosed.

pub mod chain;

use anyhow::{anyhow, bail, ensure, Context, Result};
use std::io::{BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zk_pof_modea_core::mode_a::{
    address_from_pubkey, recover_signer, sign_digest_with_key, ModeAWitness, ProofRequest,
    MAX_DEPTH, REQUEST_SCHEMA_VERSION, STATEMENT_VERSION,
};
use zk_pof_modea_core::snapshot::Snapshot;
use zk_pof_modea_toolchain::Toolchain;

/// Below this many eligible entries the prover warns: the proof hides which
/// member, but not that the customer is one of very few.
pub const DEFAULT_MIN_ANONYMITY: usize = 100;

/// Hard cap on a snapshot download (2^24 entries plus header).
const MAX_SNAPSHOT_BYTES: u64 = 84 + 24 * (1 << 24);

/// Where the wallet signature comes from.
pub enum SignatureSource {
    /// A 65-byte `r || s || v` signature the user produced in their wallet.
    Provided([u8; 65]),
    /// Show the typed data, then read the signature from the input stream.
    Prompt,
    /// DEVELOPMENT ONLY: sign with a raw key. Exists for tests and
    /// benchmarks; a customer never exports a key.
    DevKey([u8; 32]),
}

/// How the published root is checked before proving.
pub enum RootCheck {
    /// Read `SolventSetOracle` on the request's chain through this RPC URL.
    Rpc(String),
    /// The user explicitly accepted proving against an unchecked root.
    AcceptUnverified,
}

pub struct Options {
    pub request: ProofRequest,
    /// Local file path or http(s) URL of the whole-set snapshot.
    pub snapshot: String,
    pub signature: SignatureSource,
    pub root_check: RootCheck,
    pub cache_dir: PathBuf,
    /// If set, the request must name exactly this relying party.
    pub expected_relying_party: Option<String>,
    pub min_anonymity: usize,
    /// Skip the interactive "continue?" confirmations (warnings still print).
    pub assume_yes: bool,
}

/// Wall-clock time of each stage (no witness data).
#[derive(Debug, Clone, Default)]
pub struct Timings {
    pub snapshot_cached: bool,
    pub snapshot: Duration,
    pub root_check: Duration,
    pub path: Duration,
    pub witness: Duration,
    pub prove: Duration,
}

/// Everything the prover hands back. This struct is the disclosure boundary:
/// it must never gain a field derived from the wallet.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProofBundle {
    pub statement_version: u32,
    /// The request's one-time challenge (public; chosen by the relying party).
    pub challenge: String,
    pub proof: String,
    pub public_inputs: String,
}

fn hx(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}

fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Parse a request from JSON text or a `zkpof://prove?r=<base64url JSON>` link.
pub fn parse_request(text: &str) -> Result<ProofRequest> {
    let text = text.trim();
    let json = if let Some(rest) = text.strip_prefix("zkpof://prove?r=") {
        String::from_utf8(base64url_decode(rest)?).context("deep link is not UTF-8")?
    } else {
        text.to_string()
    };
    // Accept the bare request or the relying party's issue response, which
    // wraps it as `{"request": {...}, "typedData": ..., ...}`. Only the
    // request is used: the digest and typed data are always recomputed here.
    let value: serde_json::Value = serde_json::from_str(&json).context("request is not JSON")?;
    let request = match value.get("request") {
        Some(inner) => inner.clone(),
        None => value,
    };
    serde_json::from_value(request).context("not a valid ProofRequest")
}

/// Encode a request as a deep link (used by relying parties and tests).
pub fn request_deep_link(req: &ProofRequest) -> String {
    format!("zkpof://prove?r={}", base64url_encode(serde_json::to_string(req).unwrap().as_bytes()))
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn base64url_encode(data: &[u8]) -> String {
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = (b[0] as u32) << 16 | (b[1] as u32) << 8 | b[2] as u32;
        for i in 0..=chunk.len() {
            out.push(B64[(n >> (18 - 6 * i)) as usize & 63] as char);
        }
    }
    out
}

fn base64url_decode(s: &str) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.trim_end_matches('=').bytes() {
        let v = B64.iter().position(|b| *b == c).ok_or_else(|| anyhow!("invalid deep link encoding"))?;
        acc = acc << 6 | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Ok(out)
}

/// Plain-language statement of the request, shown before anything is signed.
pub fn describe(req: &ProofRequest, now: u64) -> String {
    let remaining = req.expiry.saturating_sub(now);
    format!(
        "Proof request\n\
         \x20 Relying party : {}\n\
         \x20 Unlocks       : {}\n\
         \x20 Policy        : {}\n\
         \x20 Epoch         : {}\n\
         \x20 Set root      : {}\n\
         \x20 Minimum streak: {} consecutive epoch(s) in the set\n\
         \x20 Source        : chain {} / oracle {}\n\
         \x20 Expires       : unix {} ({} min {} s from now)\n\
         \n\
         What the relying party will receive\n\
         \x20 - a proof that some wallet in the published set authorised this exact request\n\
         \x20 - the request digest, the set root and the minimum streak (it already has all three)\n\
         What stays on this computer\n\
         \x20 - your wallet address, public key and signature\n\
         \x20 - your position in the set and your exact streak\n\
         Signing does not move funds or approve any transaction.\n",
        req.relying_party,
        req.action,
        hx(&req.policy_id),
        req.epoch,
        hx(&req.solvent_set_root),
        req.min_streak,
        req.chain_id,
        hx(&req.oracle),
        req.expiry,
        remaining / 60,
        remaining % 60,
    )
}

fn cache_path(cache_dir: &Path, req: &ProofRequest) -> PathBuf {
    cache_dir.join(format!(
        "{}-{}-{}.zkpofss",
        hex::encode(req.policy_id),
        req.epoch,
        hex::encode(req.solvent_set_root)
    ))
}

/// Fetch the snapshot bytes: local file, cache hit, or one whole-file
/// download that is then cached under (policy, epoch, root).
fn load_snapshot(opts: &Options, log: &mut dyn Write) -> Result<(Vec<u8>, bool)> {
    let src = &opts.snapshot;
    if !(src.starts_with("http://") || src.starts_with("https://")) {
        return Ok((std::fs::read(src).with_context(|| format!("reading snapshot {src}"))?, false));
    }
    let cached = cache_path(&opts.cache_dir, &opts.request);
    if let Ok(bytes) = std::fs::read(&cached) {
        return Ok((bytes, true));
    }
    writeln!(log, "Downloading the whole set snapshot from {src} ...")?;
    let resp = ureq::get(src).call().map_err(|e| anyhow!("snapshot download failed: {e}"))?;
    let mut bytes = Vec::new();
    resp.into_reader()
        .take(MAX_SNAPSHOT_BYTES + 1)
        .read_to_end(&mut bytes)
        .context("snapshot download interrupted")?;
    ensure!(bytes.len() as u64 <= MAX_SNAPSHOT_BYTES, "snapshot is larger than any valid set");
    Ok((bytes, false))
}

fn store_in_cache(opts: &Options, bytes: &[u8]) {
    // Best effort; only ever called after the root was recomputed and matched.
    let path = cache_path(&opts.cache_dir, &opts.request);
    if std::fs::create_dir_all(&opts.cache_dir).is_ok() {
        let tmp = path.with_extension("tmp");
        if std::fs::write(&tmp, bytes).is_ok() {
            let _ = std::fs::rename(&tmp, &path);
        }
    }
}

fn confirm(opts: &Options, input: &mut dyn BufRead, log: &mut dyn Write, question: &str) -> Result<()> {
    if opts.assume_yes {
        return Ok(());
    }
    write!(log, "{question} [y/N] ")?;
    log.flush()?;
    let mut line = String::new();
    input.read_line(&mut line)?;
    ensure!(matches!(line.trim(), "y" | "Y" | "yes"), "stopped at your request");
    Ok(())
}

fn parse_signature(text: &str) -> Result<[u8; 65]> {
    let bytes = hex::decode(text.trim().trim_start_matches("0x")).context("signature is not hex")?;
    bytes.try_into().map_err(|_| anyhow!("expected a 65-byte signature (130 hex characters)"))
}

/// Run the whole prover flow. `input` is where confirmations and a pasted
/// signature are read from; `log` receives human-readable progress and must
/// never be given witness data.
pub fn run(
    opts: &Options,
    tc: &Toolchain,
    input: &mut dyn BufRead,
    log: &mut dyn Write,
) -> Result<(ProofBundle, Timings)> {
    let req = &opts.request;
    let mut t = Timings::default();
    let now = now_unix();

    // ── 1. Show the request and check it is one we can honour ──────────────
    ensure!(
        req.schema_version == REQUEST_SCHEMA_VERSION,
        "unsupported request schema version {}",
        req.schema_version
    );
    ensure!(req.expiry > now, "this request has already expired");
    if let Some(want) = &opts.expected_relying_party {
        ensure!(
            &req.relying_party == want,
            "request is from '{}', expected '{}'",
            req.relying_party,
            want
        );
    }
    writeln!(log, "{}", describe(req, now))?;

    // ── 2. Snapshot: whole set, checked against the request's root ─────────
    let t0 = Instant::now();
    let (bytes, cached) = load_snapshot(opts, log)?;
    t.snapshot = t0.elapsed();
    t.snapshot_cached = cached;
    let snap = Snapshot::parse(&bytes)?;
    ensure!(snap.policy_id == req.policy_id, "snapshot is for a different policy");
    ensure!(snap.epoch == req.epoch, "snapshot is for epoch {}, request wants {}", snap.epoch, req.epoch);

    // ── 3. The root must be the published one ──────────────────────────────
    // Without this a relying party could hand out a root over a set it chose
    // (in the limit, one address) and learn who the customer is from the
    // mere fact that a proof exists.
    let t0 = Instant::now();
    match &opts.root_check {
        RootCheck::Rpc(url) => {
            let entry = chain::find_set_entry(url, &req.oracle, &req.policy_id, req.epoch)
                .context("could not read the published root")?;
            ensure!(
                entry.root == req.solvent_set_root,
                "the request's set root is NOT the root published on-chain for epoch {}. Do not proceed.",
                req.epoch
            );
            ensure!(!entry.revoked, "the published root for this epoch has been revoked");
            ensure!(entry.chain_id == req.chain_id, "RPC endpoint is chain {}, request says {}", entry.chain_id, req.chain_id);
            writeln!(
                log,
                "Published root confirmed on chain {} ({}, {} members).",
                entry.chain_id,
                entry.provenance_label(),
                entry.member_count
            )?;
        }
        RootCheck::AcceptUnverified => {
            writeln!(
                log,
                "WARNING: the set root was not checked against the chain. If the relying party\n\
                 invented this set, a successful proof could reveal which wallet is yours."
            )?;
            confirm(opts, input, log, "Continue without checking the published root?")?;
        }
    }
    t.root_check = t0.elapsed();

    // ── 4. Wallet signature ────────────────────────────────────────────────
    let digest = req.digest();
    let (pk_x, pk_y, signature) = match &opts.signature {
        SignatureSource::Provided(sig) => recover_signer(&digest, sig)?,
        SignatureSource::DevKey(sk) => {
            writeln!(log, "DEVELOPMENT MODE: signing with a raw key file. Never do this with a real wallet.")?;
            sign_digest_with_key(sk, &digest)?
        }
        SignatureSource::Prompt => {
            writeln!(
                log,
                "Sign this EIP-712 typed data in your own wallet (eth_signTypedData_v4):\n\n{}\n\n\
                 EIP-712 digest: {}\nPaste the 65-byte signature (0x…) and press Enter:",
                serde_json::to_string_pretty(&req.typed_data_json())?,
                hx(&digest)
            )?;
            log.flush()?;
            let mut line = String::new();
            input.read_line(&mut line)?;
            recover_signer(&digest, &parse_signature(&line)?)?
        }
    };
    let address = address_from_pubkey(&pk_x, &pk_y);

    // ── 5. Find the address locally; root and path in one pass ─────────────
    let t0 = Instant::now();
    let found = snap.root_and_path(&address, req.min_streak);
    t.path = t0.elapsed();
    ensure!(
        found.root == req.solvent_set_root,
        "the snapshot does not hash to the request's set root (wrong or corrupted snapshot)"
    );
    if !cached && (opts.snapshot.starts_with("http://") || opts.snapshot.starts_with("https://")) {
        store_in_cache(opts, &bytes);
    }
    let Some((leaf_index, streak, siblings)) = found.member else {
        bail!("the wallet that signed is not in this set, so no proof can be made");
    };
    ensure!(
        streak >= req.min_streak,
        "this wallet has been in the set for {streak} epoch(s); the request needs {}",
        req.min_streak
    );
    ensure!(siblings.len() <= MAX_DEPTH, "set is deeper than this prover supports");
    if found.eligible < opts.min_anonymity {
        writeln!(
            log,
            "WARNING: only {} wallet(s) in this set meet the minimum streak. The proof hides which\n\
             one is yours, but the relying party learns you are one of those {}.",
            found.eligible, found.eligible
        )?;
        confirm(opts, input, log, "Continue with this small anonymity set?")?;
    }

    // ── 6. Prove ───────────────────────────────────────────────────────────
    let (padded, depth) = ModeAWitness::pad_siblings(&siblings)?;
    let witness = ModeAWitness {
        pk_x,
        pk_y,
        signature,
        streak,
        leaf_index: leaf_index as u64,
        depth,
        siblings: padded,
    };
    let publics = req.public_inputs();
    writeln!(log, "Generating the proof locally ...")?;
    let (art, pt) = tc.prove_mode_a(&witness, &publics)?;
    t.witness = pt.witness;
    t.prove = pt.prove;
    // Self-check: never hand out a proof the relying party would reject.
    ensure!(tc.verify_mode_a(&art.proof, &publics)?, "internal error: generated proof does not verify");

    Ok((
        ProofBundle {
            statement_version: STATEMENT_VERSION,
            challenge: hx(&req.challenge),
            proof: hx(&art.proof),
            public_inputs: hx(&art.public_inputs),
        },
        t,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64url_round_trips() {
        for n in 0..40usize {
            let data: Vec<u8> = (0..n).map(|i| (i * 37 + 11) as u8).collect();
            assert_eq!(base64url_decode(&base64url_encode(&data)).unwrap(), data);
        }
        assert!(base64url_decode("a b").is_err());
    }

    #[test]
    fn deep_link_round_trips() {
        let req = ProofRequest {
            schema_version: 1,
            chain_id: 1,
            oracle: [1; 20],
            relying_party: "bank.example".into(),
            account: [2; 32],
            action: "card-tier:gold".into(),
            policy_id: [3; 32],
            epoch: 9,
            solvent_set_root: [4; 32],
            min_streak: 2,
            challenge: [5; 32],
            expiry: 99,
        };
        assert_eq!(parse_request(&request_deep_link(&req)).unwrap(), req);
        assert_eq!(parse_request(&serde_json::to_string(&req).unwrap()).unwrap(), req);
    }

    #[test]
    fn bundle_has_exactly_the_public_fields() {
        let b = ProofBundle {
            statement_version: 1,
            challenge: "0x00".into(),
            proof: "0x01".into(),
            public_inputs: "0x02".into(),
        };
        let v = serde_json::to_value(&b).unwrap();
        let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort();
        assert_eq!(keys, ["challenge", "proof", "publicInputs", "statementVersion"]);
    }
}
