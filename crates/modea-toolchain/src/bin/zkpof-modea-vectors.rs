//! Reference vectors and differential fuzzing for the Mode A circuit.
//!
//! ```text
//! zkpof-modea-vectors gen  [--out FILE] [--random N]
//! zkpof-modea-vectors run  [--vectors FILE] [--jobs N]
//! zkpof-modea-vectors fuzz [--count N] [--seed S] [--jobs N]
//! zkpof-modea-vectors emit --name VECTOR      (prints its Prover.toml)
//! zkpof-modea-vectors fixture --entries N --out-dir DIR   (benchmark set + request + dev key)
//! ```
//!
//! `gen` builds sets and paths with `zk-pof-common` and writes JSON vectors
//! (witness, public inputs, expected result). The expected result is always
//! what `execute_mode_a_statement` returns, cross-checked against the intent
//! of the case, so a vector can never disagree with the reference.
//!
//! `run` and `fuzz` solve every witness with the pinned `nargo` and fail on
//! any disagreement between the circuit and the reference.
//!
//! Everything is derived from a seed with SHA-256, so output is reproducible.

use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use zk_pof_modea_core::mode_a::{
    address_from_pubkey, execute_mode_a_statement, sign_digest_with_key, ModeAPublicInputs,
    ModeAWitness, ProofRequest, MAX_DEPTH, REQUEST_SCHEMA_VERSION,
};
use zk_pof_common::solvent_set::{SolventEntry, SolventSet};
use zk_pof_modea_toolchain::{default_circuit_dir, Toolchain};

// secp256k1 group order n, big-endian.
const N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

/// Deterministic byte stream: SHA-256(seed || counter).
struct Rng {
    seed: [u8; 32],
    ctr: u64,
}

impl Rng {
    fn new(label: &str, seed: u64) -> Self {
        let mut h = Sha256::new();
        h.update(b"zkpof-modea-vectors:");
        h.update(label.as_bytes());
        h.update(seed.to_be_bytes());
        Self { seed: h.finalize().into(), ctr: 0 }
    }
    fn bytes32(&mut self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(self.seed);
        h.update(self.ctr.to_be_bytes());
        self.ctr += 1;
        h.finalize().into()
    }
    fn u64(&mut self) -> u64 {
        u64::from_be_bytes(self.bytes32()[..8].try_into().unwrap())
    }
    fn below(&mut self, n: u64) -> u64 {
        self.u64() % n
    }
    /// A valid secp256k1 secret key.
    fn secret_key(&mut self) -> [u8; 32] {
        loop {
            let k = self.bytes32();
            if k != [0u8; 32] && k < N {
                return k;
            }
        }
    }
}

fn be_sub(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let d = a[i] as i16 - b[i] as i16 - borrow;
        out[i] = d.rem_euclid(256) as u8;
        borrow = (d < 0) as i16;
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WitnessJson {
    pk_x: String,
    pk_y: String,
    signature: String,
    streak: u32,
    leaf_index: u64,
    depth: u8,
    siblings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PublicsJson {
    request_digest: String,
    solvent_set_root: String,
    min_streak: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Vector {
    name: String,
    /// `valid`, `invalid_witness` or `must_still_accept`.
    kind: String,
    expect_accept: bool,
    set_size: usize,
    witness: WitnessJson,
    public_inputs: PublicsJson,
}

fn h(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}

fn unhex<const L: usize>(s: &str) -> Result<[u8; L]> {
    hex::decode(s.trim_start_matches("0x"))?
        .try_into()
        .map_err(|_| anyhow::anyhow!("expected {L} bytes"))
}

impl Vector {
    fn new(name: String, kind: &str, set_size: usize, w: &ModeAWitness, p: &ModeAPublicInputs) -> Self {
        Self {
            name,
            kind: kind.into(),
            expect_accept: execute_mode_a_statement(w, p).is_ok(),
            set_size,
            witness: WitnessJson {
                pk_x: h(&w.pk_x),
                pk_y: h(&w.pk_y),
                signature: h(&w.signature),
                streak: w.streak,
                leaf_index: w.leaf_index,
                depth: w.depth,
                siblings: w.siblings.iter().map(|s| h(s)).collect(),
            },
            public_inputs: PublicsJson {
                request_digest: h(&p.request_digest),
                solvent_set_root: h(&p.solvent_set_root),
                min_streak: p.min_streak,
            },
        }
    }

    fn decode(&self) -> Result<(ModeAWitness, ModeAPublicInputs)> {
        ensure!(self.witness.siblings.len() == MAX_DEPTH, "{}: wrong sibling count", self.name);
        let mut siblings = [[0u8; 32]; MAX_DEPTH];
        for (i, s) in self.witness.siblings.iter().enumerate() {
            siblings[i] = unhex(s)?;
        }
        Ok((
            ModeAWitness {
                pk_x: unhex(&self.witness.pk_x)?,
                pk_y: unhex(&self.witness.pk_y)?,
                signature: unhex(&self.witness.signature)?,
                streak: self.witness.streak,
                leaf_index: self.witness.leaf_index,
                depth: self.witness.depth,
                siblings,
            },
            ModeAPublicInputs {
                request_digest: unhex(&self.public_inputs.request_digest)?,
                solvent_set_root: unhex(&self.public_inputs.solvent_set_root)?,
                min_streak: self.public_inputs.min_streak,
            },
        ))
    }
}

/// A set, the keys behind it, and a request against its root.
struct Scenario {
    keys: Vec<[u8; 32]>,
    set: SolventSet,
    request: ProofRequest,
}

impl Scenario {
    fn new(rng: &mut Rng, size: usize, min_streak: u32, member_streak: impl Fn(usize) -> u32) -> Self {
        let keys: Vec<[u8; 32]> = (0..size).map(|_| rng.secret_key()).collect();
        let entries = keys
            .iter()
            .enumerate()
            .map(|(i, k)| {
                let (x, y, _) = sign_digest_with_key(k, &[1u8; 32]).unwrap();
                SolventEntry { address: address_from_pubkey(&x, &y), streak: member_streak(i) }
            })
            .collect();
        let set = SolventSet::from_entries(entries);
        let request = ProofRequest {
            schema_version: REQUEST_SCHEMA_VERSION,
            chain_id: 1,
            oracle: rng.bytes32()[..20].try_into().unwrap(),
            relying_party: "bank.example".into(),
            account: rng.bytes32(),
            action: "card-tier:gold".into(),
            policy_id: rng.bytes32(),
            epoch: rng.below(1000),
            solvent_set_root: set.root(),
            min_streak,
            challenge: rng.bytes32(),
            expiry: 1_800_000_000 + rng.below(1_000_000),
        };
        Self { keys, set, request }
    }

    /// The honest witness for the member whose key is `keys[k]`.
    fn witness(&self, k: usize) -> (ModeAWitness, ModeAPublicInputs) {
        self.witness_for_request(k, &self.request)
    }

    fn witness_for_request(&self, k: usize, request: &ProofRequest) -> (ModeAWitness, ModeAPublicInputs) {
        let p = request.public_inputs();
        let (pk_x, pk_y, signature) = sign_digest_with_key(&self.keys[k], &p.request_digest).unwrap();
        let address = address_from_pubkey(&pk_x, &pk_y);
        let (index, streak, sibs) = self.set.path_for(&address).expect("member");
        let (siblings, depth) = ModeAWitness::pad_siblings(&sibs).unwrap();
        (
            ModeAWitness { pk_x, pk_y, signature, streak, leaf_index: index as u64, depth, siblings },
            p,
        )
    }

    /// Index into `keys` of the member at canonical leaf position `pos`.
    fn key_at_leaf(&self, pos: usize) -> usize {
        let target = self.set.entries()[pos].address;
        self.keys
            .iter()
            .position(|k| {
                let (x, y, _) = sign_digest_with_key(k, &[1u8; 32]).unwrap();
                address_from_pubkey(&x, &y) == target
            })
            .unwrap()
    }
}

/// An honest witness whose path uses all MAX_DEPTH levels.
fn synthetic_full_depth(rng: &mut Rng) -> (ModeAWitness, ModeAPublicInputs) {
    let key = rng.secret_key();
    let streak = 1 + rng.below(50) as u32;
    let leaf_index = rng.below(1 << MAX_DEPTH);
    let mut siblings = [[0u8; 32]; MAX_DEPTH];
    for s in siblings.iter_mut() {
        *s = rng.bytes32();
    }
    let (pk_x, pk_y, _) = sign_digest_with_key(&key, &[1u8; 32]).unwrap();
    let address = address_from_pubkey(&pk_x, &pk_y);
    let mut node = zk_pof_common::solvent_set::compute_solvent_leaf(&address, streak);
    for (lvl, sib) in siblings.iter().enumerate() {
        let mut h = Sha256::new();
        if (leaf_index >> lvl) & 1 == 0 {
            h.update(node);
            h.update(sib);
        } else {
            h.update(sib);
            h.update(node);
        }
        node = h.finalize().into();
    }
    let p = ModeAPublicInputs {
        request_digest: rng.bytes32(),
        solvent_set_root: node,
        min_streak: streak,
    };
    let (_, _, signature) = sign_digest_with_key(&key, &p.request_digest).unwrap();
    (
        ModeAWitness { pk_x, pk_y, signature, streak, leaf_index, depth: MAX_DEPTH as u8, siblings },
        p,
    )
}

/// Mutations of an honest witness. Each returns a label; whether the result
/// must be accepted is decided by the reference, not assumed here.
const MUTATIONS: &[&str] = &[
    "none",
    "sig_bit_flip",
    "sig_high_s",
    "sig_from_other_key",
    "pk_other_member",
    "pk_off_curve",
    "sig_r_zero",
    "sig_s_zero",
    "streak_inflated",
    "streak_deflated",
    "min_streak_above",
    "index_bit_flip_in_depth",
    "index_bit_set_above_depth",
    "index_bit_24",
    "depth_plus_one",
    "depth_minus_one",
    "depth_over_max",
    "sibling_flip_in_depth",
    "sibling_flip_beyond_depth",
    "sibling_swapped_levels",
    "digest_changed",
    "root_changed_hi",
    "root_changed_lo",
    "fresh_request_resigned",
];

fn mutate(label: &str, sc: &Scenario, k: usize, rng: &mut Rng) -> (ModeAWitness, ModeAPublicInputs) {
    let (mut w, mut p) = sc.witness(k);
    let depth = w.depth as usize;
    match label {
        "none" => {}
        "sig_bit_flip" => {
            let i = rng.below(64) as usize;
            w.signature[i] ^= 1 << rng.below(8);
        }
        "sig_high_s" => {
            let s: [u8; 32] = w.signature[32..].try_into().unwrap();
            w.signature[32..].copy_from_slice(&be_sub(&N, &s));
        }
        "sig_from_other_key" => {
            let other = rng.secret_key();
            let (_, _, sig) = sign_digest_with_key(&other, &p.request_digest).unwrap();
            w.signature = sig;
        }
        "pk_other_member" => {
            // A key that is NOT this leaf's: its signature verifies, but the
            // address it derives is not at this path.
            let other = rng.secret_key();
            let (x, y, sig) = sign_digest_with_key(&other, &p.request_digest).unwrap();
            w.pk_x = x;
            w.pk_y = y;
            w.signature = sig;
        }
        "pk_off_curve" => w.pk_y[31] ^= 1,
        "sig_r_zero" => w.signature[..32].fill(0),
        "sig_s_zero" => w.signature[32..].fill(0),
        "streak_inflated" => w.streak += 1,
        "streak_deflated" => w.streak = w.streak.saturating_sub(1),
        "min_streak_above" => p.min_streak = w.streak + 1,
        "index_bit_flip_in_depth" => {
            if depth > 0 {
                w.leaf_index ^= 1 << rng.below(depth as u64);
            } else {
                w.leaf_index = 1;
            }
        }
        "index_bit_set_above_depth" => {
            let span = (MAX_DEPTH - depth) as u64;
            if span > 0 {
                w.leaf_index |= 1 << (depth as u64 + rng.below(span));
            }
        }
        "index_bit_24" => w.leaf_index |= 1 << MAX_DEPTH,
        "depth_plus_one" => w.depth += 1,
        "depth_minus_one" => w.depth = w.depth.saturating_sub(1),
        "depth_over_max" => w.depth = (MAX_DEPTH + 1) as u8,
        "sibling_flip_in_depth" => {
            if depth > 0 {
                let lvl = rng.below(depth as u64) as usize;
                w.siblings[lvl][rng.below(32) as usize] ^= 1 << rng.below(8);
            } else {
                // No active level exists; tamper the leaf's key instead.
                w.pk_x[0] ^= 1;
            }
        }
        "sibling_flip_beyond_depth" => {
            for lvl in depth..MAX_DEPTH {
                w.siblings[lvl] = rng.bytes32();
            }
        }
        "sibling_swapped_levels" => {
            if depth >= 2 {
                w.siblings.swap(0, 1);
            } else {
                w.streak += 1;
            }
        }
        "digest_changed" => p.request_digest[rng.below(32) as usize] ^= 1 << rng.below(8),
        "root_changed_hi" => p.solvent_set_root[rng.below(16) as usize] ^= 1 << rng.below(8),
        "root_changed_lo" => p.solvent_set_root[16 + rng.below(16) as usize] ^= 1 << rng.below(8),
        "fresh_request_resigned" => {
            let mut req = sc.request.clone();
            req.challenge = rng.bytes32();
            req.account = rng.bytes32();
            return sc.witness_for_request(k, &req);
        }
        other => panic!("unknown mutation {other}"),
    }
    (w, p)
}

/// What each mutation is meant to demonstrate. `None` = depends on the case.
fn intended(label: &str) -> Option<bool> {
    match label {
        "none" | "sibling_flip_beyond_depth" | "fresh_request_resigned" => Some(true),
        // `index_bit_flip_in_depth` is legitimately accepted at a
        // duplicated-last-node position: there the sibling equals the node
        // itself, so left/right order does not matter and the index has two
        // encodings. The same leaf is proven either way (the index is
        // private), so this is not a soundness gap; the reference decides.
        "streak_deflated" | "sibling_swapped_levels" | "depth_minus_one"
        | "index_bit_flip_in_depth" => None,
        _ => Some(false),
    }
}

fn generate(random: usize) -> Result<Vec<Vector>> {
    let mut out = Vec::new();
    let mut rng = Rng::new("gen", 1);

    // Edge-case set sizes: 1, 2, 3, 2^k, 2^k + 1; first and last leaf; every
    // position of small sets (covers the duplicated-last-node positions).
    for size in [1usize, 2, 3, 4, 5, 7, 8, 9, 16, 17, 33, 64, 65, 129, 1024, 1025] {
        let sc = Scenario::new(&mut rng, size, 3, |i| 3 + (i as u32 % 4));
        let positions: Vec<usize> = if size <= 9 {
            (0..size).collect()
        } else {
            vec![0, 1, size / 2, size - 2, size - 1]
        };
        for pos in positions {
            let (w, p) = sc.witness(sc.key_at_leaf(pos));
            let v = Vector::new(format!("edge/size{size}/leaf{pos}"), "valid", size, &w, &p);
            ensure!(v.expect_accept, "{} must be valid", v.name);
            out.push(v);
        }
    }

    // streak == minStreak exactly, and one below.
    let sc = Scenario::new(&mut rng, 6, 5, |_| 5);
    let (w, p) = sc.witness(0);
    out.push(Vector::new("edge/streak_equals_min".into(), "valid", 6, &w, &p));
    let sc = Scenario::new(&mut rng, 6, 6, |_| 5);
    let (w, p) = sc.witness(0);
    out.push(Vector::new("edge/streak_one_below_min".into(), "invalid_witness", 6, &w, &p));
    ensure!(out[out.len() - 2].expect_accept && !out[out.len() - 1].expect_accept);

    // min_streak 0 and the u32 maximum streak.
    let sc = Scenario::new(&mut rng, 3, 0, |_| u32::MAX);
    let (w, p) = sc.witness(1);
    out.push(Vector::new("edge/streak_u32_max_min_zero".into(), "valid", 3, &w, &p));

    // Every mutation against sets of depth 0, 1 and a few deeper ones.
    for size in [1usize, 2, 5, 12, 100] {
        let sc = Scenario::new(&mut rng, size, 2, |i| 2 + (i as u32 % 3));
        for label in MUTATIONS {
            let k = rng.below(size as u64) as usize;
            let (w, p) = mutate(label, &sc, k, &mut rng);
            let mut v = Vector::new(format!("mutation/size{size}/{label}"), "", size, &w, &p);
            v.kind = if v.expect_accept {
                if *label == "none" { "valid" } else { "must_still_accept" }
            } else {
                "invalid_witness"
            }
            .into();
            if let Some(want) = intended(label) {
                // Mutations that degenerate at depth 0 (no bit to flip) are
                // still recorded with the reference's verdict.
                let degenerate = size == 1
                    && matches!(*label, "index_bit_set_above_depth" | "depth_plus_one");
                ensure!(
                    v.expect_accept == want || degenerate,
                    "{}: reference says accept={}, intended {}",
                    v.name,
                    v.expect_accept,
                    want
                );
            }
            out.push(v);
        }
    }

    // Full-depth paths. No real set here has 2^23+ members, so these use a
    // synthetic path: random siblings, root folded from them. They are the
    // only vectors in which every one of the MAX_DEPTH levels is active.
    for i in 0..4 {
        let (w, p) = synthetic_full_depth(&mut rng);
        out.push(Vector::new(format!("fulldepth/{i}/valid"), "valid", 0, &w, &p));
        ensure!(out.last().unwrap().expect_accept);
        for (label, f) in [
            ("depth_over_max", (|w: &mut ModeAWitness| w.depth = (MAX_DEPTH + 1) as u8) as fn(&mut ModeAWitness)),
            ("depth_255", |w| w.depth = 255),
            ("depth_minus_one", |w| w.depth -= 1),
            ("index_bit_24", |w| w.leaf_index |= 1 << MAX_DEPTH),
            ("top_sibling_flip", |w| w.siblings[MAX_DEPTH - 1][31] ^= 1),
            ("top_index_bit_flip", |w| w.leaf_index ^= 1 << (MAX_DEPTH - 1)),
        ] {
            let mut bad = w.clone();
            f(&mut bad);
            let v = Vector::new(format!("fulldepth/{i}/{label}"), "invalid_witness", 0, &bad, &p);
            ensure!(!v.expect_accept, "{} must be rejected", v.name);
            out.push(v);
        }
    }

    // Random valid vectors.
    for i in 0..random {
        let size = 1 + rng.below(300) as usize;
        let min = rng.below(5) as u32;
        let sc = Scenario::new(&mut rng, size, min, |j| min + (j as u32 % 7));
        let k = rng.below(size as u64) as usize;
        let (w, p) = sc.witness(k);
        let v = Vector::new(format!("random/{i:03}"), "valid", size, &w, &p);
        ensure!(v.expect_accept, "{} must be valid", v.name);
        out.push(v);
    }
    Ok(out)
}

struct Job {
    name: String,
    witness: ModeAWitness,
    publics: ModeAPublicInputs,
    expect: bool,
}

/// Solve every job with nargo; return the names where circuit != reference.
fn run_jobs(tc: &Toolchain, circuit: &Path, jobs: Vec<Job>, threads: usize) -> Result<Vec<String>> {
    tc.compile(circuit)?;
    let next = AtomicUsize::new(0);
    let disagreements = Mutex::new(Vec::new());
    let errors = Mutex::new(Vec::new());
    let total = jobs.len();
    std::thread::scope(|s| {
        for t in 0..threads.max(1) {
            let (jobs, next, disagreements, errors) = (&jobs, &next, &disagreements, &errors);
            s.spawn(move || {
                let name = format!("vecrun_{}_{t}", std::process::id());
                let toml = circuit.join(format!("{name}.toml"));
                loop {
                    let i = next.fetch_add(1, Ordering::SeqCst);
                    if i >= total {
                        break;
                    }
                    let job = &jobs[i];
                    if let Err(e) = std::fs::write(&toml, job.witness.to_prover_toml(&job.publics)) {
                        errors.lock().unwrap().push(format!("{}: {e}", job.name));
                        break;
                    }
                    match tc.execute(circuit, &name) {
                        Ok(w) => {
                            let accepted = w.is_some();
                            if accepted != job.expect {
                                disagreements.lock().unwrap().push(format!(
                                    "{}: circuit accept={accepted}, reference accept={}",
                                    job.name, job.expect
                                ));
                            }
                        }
                        Err(e) => errors.lock().unwrap().push(format!("{}: {e:#}", job.name)),
                    }
                    if (i + 1) % 500 == 0 {
                        eprintln!("  {}/{total}", i + 1);
                    }
                }
                let _ = std::fs::remove_file(&toml);
                let _ = std::fs::remove_file(circuit.join("target").join(format!("{name}.gz")));
            });
        }
    });
    let errors = errors.into_inner().unwrap();
    if !errors.is_empty() {
        bail!("{} tool failures, first: {}", errors.len(), errors[0]);
    }
    Ok(disagreements.into_inner().unwrap())
}

fn arg(args: &[String], flag: &str) -> Option<String> {
    args.iter().position(|a| a == flag).and_then(|i| args.get(i + 1).cloned())
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let circuit = arg(&args, "--circuit").map(PathBuf::from).unwrap_or_else(default_circuit_dir);
    let default_vectors = circuit.join("vectors/vectors.json");
    let jobs_n: usize = arg(&args, "--jobs").map(|s| s.parse()).transpose()?.unwrap_or(8);

    match args.first().map(String::as_str) {
        Some("gen") => {
            let out = arg(&args, "--out").map(PathBuf::from).unwrap_or(default_vectors);
            let random: usize = arg(&args, "--random").map(|s| s.parse()).transpose()?.unwrap_or(100);
            let vectors = generate(random)?;
            std::fs::create_dir_all(out.parent().unwrap())?;
            std::fs::write(&out, serde_json::to_string_pretty(&vectors)? + "\n")?;
            let accept = vectors.iter().filter(|v| v.expect_accept).count();
            println!(
                "wrote {} vectors ({accept} accept, {} reject) to {}",
                vectors.len(),
                vectors.len() - accept,
                out.display()
            );
        }
        Some("run") => {
            let path = arg(&args, "--vectors").map(PathBuf::from).unwrap_or(default_vectors);
            let vectors: Vec<Vector> = serde_json::from_slice(
                &std::fs::read(&path).with_context(|| format!("reading {}", path.display()))?,
            )?;
            let mut jobs = Vec::new();
            for v in &vectors {
                let (witness, publics) = v.decode()?;
                // The stored expectation must still match the reference.
                let reference = execute_mode_a_statement(&witness, &publics).is_ok();
                ensure!(
                    reference == v.expect_accept,
                    "{}: stored expectation is stale (reference now says {reference})",
                    v.name
                );
                jobs.push(Job { name: v.name.clone(), witness, publics, expect: v.expect_accept });
            }
            let tc = Toolchain::locate()?;
            let n = jobs.len();
            let accept = jobs.iter().filter(|j| j.expect).count();
            let bad = run_jobs(&tc, &circuit, jobs, jobs_n)?;
            for b in &bad {
                eprintln!("DISAGREE {b}");
            }
            ensure!(bad.is_empty(), "{} of {n} vectors disagree with the circuit", bad.len());
            println!("{n} vectors agree with the circuit ({accept} accepted, {} rejected)", n - accept);
        }
        Some("fuzz") => {
            let count: usize = arg(&args, "--count").map(|s| s.parse()).transpose()?.unwrap_or(10_000);
            let seed: u64 = arg(&args, "--seed").map(|s| s.parse()).transpose()?.unwrap_or(1);
            let mut rng = Rng::new("fuzz", seed);
            let mut jobs = Vec::with_capacity(count);
            let mut per_label = std::collections::BTreeMap::<&str, (usize, usize)>::new();
            while jobs.len() < count {
                // One scenario serves a handful of cases to keep key
                // generation from dominating.
                let span = if rng.below(4) == 0 { 2000 } else { 60 };
                let size = 1 + rng.below(span) as usize;
                let min = rng.below(4) as u32;
                let sc = Scenario::new(&mut rng, size, min, |j| min + (j as u32 % 5));
                for _ in 0..8 {
                    if jobs.len() >= count {
                        break;
                    }
                    let label = MUTATIONS[rng.below(MUTATIONS.len() as u64) as usize];
                    let k = rng.below(size as u64) as usize;
                    let (witness, publics) = mutate(label, &sc, k, &mut rng);
                    let expect = execute_mode_a_statement(&witness, &publics).is_ok();
                    let e = per_label.entry(label).or_default();
                    if expect { e.0 += 1 } else { e.1 += 1 }
                    jobs.push(Job {
                        name: format!("fuzz/seed{seed}/{}/{label}/size{size}", jobs.len()),
                        witness,
                        publics,
                        expect,
                    });
                }
            }
            let accept = jobs.iter().filter(|j| j.expect).count();
            let tc = Toolchain::locate()?;
            let bad = run_jobs(&tc, &circuit, jobs, jobs_n)?;
            for b in &bad {
                eprintln!("DISAGREE {b}");
            }
            for (label, (a, r)) in &per_label {
                println!("  {label:28} accept {a:5}  reject {r:5}");
            }
            ensure!(bad.is_empty(), "{} of {count} fuzz cases disagree", bad.len());
            println!(
                "fuzz seed {seed}: {count} witnesses, circuit and reference agree on all ({accept} accepted, {} rejected)",
                count - accept
            );
        }
        Some("fixture") => {
            // A synthetic set of N entries containing one development key,
            // plus a request against it. For benchmarks and manual runs only.
            let entries: usize = arg(&args, "--entries").context("--entries required")?.parse()?;
            let out = PathBuf::from(arg(&args, "--out-dir").context("--out-dir required")?);
            let min_streak: u32 = arg(&args, "--min-streak").map(|s| s.parse()).transpose()?.unwrap_or(3);
            ensure!(entries >= 1 && entries <= 1 << MAX_DEPTH, "--entries out of range");
            std::fs::create_dir_all(&out)?;
            let mut rng = Rng::new("fixture", entries as u64);
            let key = rng.secret_key();
            let (x, y, _) = sign_digest_with_key(&key, &[1u8; 32])?;
            let mut list = vec![SolventEntry { address: address_from_pubkey(&x, &y), streak: min_streak + 2 }];
            while list.len() < entries {
                let b = rng.bytes32();
                list.push(SolventEntry {
                    address: b[..20].try_into().unwrap(),
                    streak: 1 + (b[31] as u32 % 8),
                });
            }
            let set = SolventSet::from_entries(list);
            ensure!(set.len() == entries, "address collision in fixture");
            let policy_id = rng.bytes32();
            let epoch = 1;
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
            let request = ProofRequest {
                schema_version: REQUEST_SCHEMA_VERSION,
                chain_id: 31337,
                oracle: rng.bytes32()[..20].try_into().unwrap(),
                relying_party: "bank.example".into(),
                account: rng.bytes32(),
                action: "card-tier:gold".into(),
                policy_id,
                epoch,
                solvent_set_root: set.root(),
                min_streak,
                challenge: rng.bytes32(),
                expiry: now + 7 * 24 * 3600,
            };
            let snap = zk_pof_modea_core::snapshot::encode(&policy_id, epoch, &set);
            std::fs::write(out.join("snapshot.bin"), &snap)?;
            std::fs::write(out.join("request.json"), serde_json::to_string_pretty(&request)? + "\n")?;
            std::fs::write(out.join("dev-key.hex"), hex::encode(key) + "\n")?;
            // What any other implementation (the browser prover) must
            // reproduce for this fixture.
            let address = address_from_pubkey(&x, &y);
            let (leaf_index, streak, siblings) = set.path_for(&address).unwrap();
            let eligible = set.entries().iter().filter(|e| e.streak >= min_streak).count();
            let expected = serde_json::json!({
                "digest": h(&request.digest()),
                "publicInputs": h(&request.public_inputs().encode()),
                "address": h(&address),
                "leafIndex": leaf_index,
                "streak": streak,
                "depth": siblings.len(),
                "siblings": siblings.iter().map(|s| h(s)).collect::<Vec<_>>(),
                "root": h(&set.root()),
                "entries": entries,
                "eligible": eligible,
                "typedData": request.typed_data_json(),
            });
            std::fs::write(out.join("expected.json"), serde_json::to_string_pretty(&expected)? + "\n")?;
            println!(
                "fixture: {entries} entries, snapshot {} bytes, depth {}, in {}",
                snap.len(),
                set.path_for(&address_from_pubkey(&x, &y)).unwrap().2.len(),
                out.display()
            );
        }
        Some("emit") => {
            // Print the Prover.toml of one stored vector (for manual proving).
            let path = arg(&args, "--vectors").map(PathBuf::from).unwrap_or(default_vectors);
            let name = arg(&args, "--name").context("--name required")?;
            let vectors: Vec<Vector> = serde_json::from_slice(&std::fs::read(&path)?)?;
            let v = vectors.iter().find(|v| v.name == name).context("no such vector")?;
            let (w, p) = v.decode()?;
            print!("{}", w.to_prover_toml(&p));
        }
        _ => bail!("usage: zkpof-modea-vectors <gen|run|fuzz|emit|fixture> [options]"),
    }
    Ok(())
}
