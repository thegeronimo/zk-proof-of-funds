//! End-to-end tests of the standalone prover, with real proofs.
//!
//! A local HTTP server stands in for the snapshot host and a second one for
//! the user's RPC endpoint; both record every byte they are sent, so the
//! tests can check what leaves the prover.

use std::io::{BufRead, BufReader, Cursor, Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use zk_pof_modea_core::mode_a::{
    address_from_pubkey, sign_digest_with_key, ModeAPublicInputs, ProofRequest,
    REQUEST_SCHEMA_VERSION,
};
use zk_pof_modea_core::snapshot;
use zk_pof_common::solvent_set::{SolventEntry, SolventSet};
use zk_pof_modea_prover::{run, Options, ProofBundle, RootCheck, SignatureSource};
use zk_pof_modea_toolchain::{ScratchDir, Toolchain};

/// Tests in this file prove under one process id; the leftover-directory
/// check must not observe another test's live scratch directory.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

const ORACLE: [u8; 20] = [0x0c; 20];
const POLICY: [u8; 32] = [0x70; 32];
const EPOCH: u64 = 12;

/// Tiny HTTP/1.1 server: one handler, every request recorded verbatim.
struct Server {
    url: String,
    seen: Arc<Mutex<Vec<String>>>,
}

fn serve(handler: impl Fn(&str, &str) -> Vec<u8> + Send + 'static) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut head = String::new();
            let mut len = 0usize;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap_or(0);
                }
                head.push_str(&line);
            }
            let mut body = vec![0u8; len];
            let _ = reader.read_exact(&mut body);
            let body = String::from_utf8_lossy(&body).to_string();
            log.lock().unwrap().push(format!("{head}\n{body}"));
            let path = head.split_whitespace().nth(1).unwrap_or("").to_string();
            let out = handler(&path, &body);
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                out.len()
            );
            let _ = stream.write_all(&out);
        }
    });
    Server { url, seen }
}

struct World {
    keys: Vec<[u8; 32]>,
    set: SolventSet,
    snapshot: Vec<u8>,
}

fn world(n: u8, streak: u32) -> World {
    let keys: Vec<[u8; 32]> = (1..=n).map(|i| [i; 32]).collect();
    let set = SolventSet::from_entries(
        keys.iter().map(|k| SolventEntry { address: addr(k), streak }).collect(),
    );
    let snapshot = snapshot::encode(&POLICY, EPOCH, &set);
    World { keys, set, snapshot }
}

fn addr(key: &[u8; 32]) -> [u8; 20] {
    let (x, y, _) = sign_digest_with_key(key, &[1; 32]).unwrap();
    address_from_pubkey(&x, &y)
}

fn request(root: [u8; 32], min_streak: u32, challenge: u8) -> ProofRequest {
    ProofRequest {
        schema_version: REQUEST_SCHEMA_VERSION,
        chain_id: 31337,
        oracle: ORACLE,
        relying_party: "bank.example".into(),
        account: [0xac; 32],
        action: "card-tier:gold".into(),
        policy_id: POLICY,
        epoch: EPOCH,
        solvent_set_root: root,
        min_streak,
        challenge: [challenge; 32],
        expiry: now() + 600,
    }
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

fn word(v: u64) -> String {
    format!("{v:064x}")
}

/// An RPC endpoint with one published entry for (POLICY, EPOCH).
fn rpc_server(root: [u8; 32], revoked: bool) -> Server {
    serve(move |_, body| {
        let req: serde_json::Value = serde_json::from_str(body).unwrap();
        let result = match req["method"].as_str().unwrap() {
            "eth_chainId" => "0x7a69".to_string(),
            "eth_call" => {
                let data = req["params"][0]["data"].as_str().unwrap();
                // selector (4 bytes) + policyId [+ index]
                if data.len() == 2 + 8 + 64 {
                    format!("0x{}", word(3)) // latestSetIndex
                } else {
                    let index = u64::from_str_radix(&data[data.len() - 16..], 16).unwrap();
                    // Index 3 is a later epoch; index 2 is the one asked for.
                    let (r, epoch) = if index == 2 { (root, EPOCH) } else { ([0xee; 32], EPOCH + 1) };
                    format!(
                        "0x{}{}{}{}{}{}{}{}{}{}{}{}{}",
                        hex::encode(r),
                        hex::encode([0xcc; 32]),
                        hex::encode([0xaa; 32]),
                        hex::encode([0xbb; 32]),
                        word(epoch),
                        word(19_000_000),
                        word(1_700_000_000),
                        word(19_007_200),
                        word(5),
                        word(2),
                        word(0),
                        word(0),
                        word(revoked as u64)
                    )
                }
            }
            other => panic!("unexpected RPC method {other}"),
        };
        serde_json::json!({"jsonrpc": "2.0", "id": 1, "result": result}).to_string().into_bytes()
    })
}

fn options(req: ProofRequest, snapshot: String, sig: SignatureSource, root_check: RootCheck, cache: &ScratchDir) -> Options {
    Options {
        request: req,
        snapshot,
        signature: sig,
        root_check,
        cache_dir: cache.path().join("cache"),
        expected_relying_party: Some("bank.example".into()),
        min_anonymity: 3,
        assume_yes: false,
    }
}

fn go(opts: &Options, stdin: &str) -> (anyhow::Result<ProofBundle>, String) {
    let tc = Toolchain::locate().expect("pinned nargo + bb must be installed");
    let mut log = Vec::new();
    let r = run(opts, &tc, &mut Cursor::new(stdin.as_bytes().to_vec()), &mut log).map(|(b, _)| b);
    (r, String::from_utf8(log).unwrap())
}

/// Every private value for `key` signing `req`, as lowercase hex needles.
fn private_needles(key: &[u8; 32], req: &ProofRequest, w: &World) -> Vec<(&'static str, String)> {
    let (x, y, sig) = sign_digest_with_key(key, &req.digest()).unwrap();
    let a = address_from_pubkey(&x, &y);
    let (_, _, siblings) = w.set.path_for(&a).unwrap();
    let mut out = vec![
        ("address", hex::encode(a)),
        ("pk_x", hex::encode(x)),
        ("pk_y", hex::encode(y)),
        ("sig_r", hex::encode(&sig[..32])),
        ("sig_s", hex::encode(&sig[32..])),
        ("secret key", hex::encode(key)),
    ];
    for s in siblings {
        out.push(("merkle sibling", hex::encode(s)));
    }
    out
}

fn assert_no_leak(what: &str, text: &str, needles: &[(&'static str, String)]) {
    let lower = text.to_ascii_lowercase();
    for (name, needle) in needles {
        assert!(!lower.contains(needle), "{what} contains the {name}");
    }
}

#[test]
fn url_snapshot_rpc_root_check_and_cache() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let w = world(5, 4);
    let bytes = w.snapshot.clone();
    let snap = serve(move |_, _| bytes.clone());
    let rpc = rpc_server(w.set.root(), false);
    let cache = ScratchDir::new("test-cache").unwrap();
    let req = request(w.set.root(), 3, 1);
    let key = w.keys[2];
    let needles = private_needles(&key, &req, &w);

    // Negative control for the leak detector itself: it must fire on text
    // that does contain the address.
    let leaky = format!("member 0x{}", needles[0].1.to_ascii_uppercase());
    assert!(std::panic::catch_unwind(|| assert_no_leak("control", &leaky, &needles)).is_err());

    let url = format!("{}/v2/solvent_set/{}/snapshot.bin?epoch={EPOCH}", snap.url, hex::encode(POLICY));
    let opts = options(req.clone(), url, SignatureSource::DevKey(key), RootCheck::Rpc(rpc.url.clone()), &cache);
    let (bundle, log) = go(&opts, "");
    let bundle = bundle.unwrap();

    // The bundle is a valid proof of exactly the requested statement…
    let tc = Toolchain::locate().unwrap();
    let proof = hex::decode(&bundle.proof[2..]).unwrap();
    assert!(tc.verify_mode_a(&proof, &req.public_inputs()).unwrap());
    assert_eq!(
        ModeAPublicInputs::decode(&hex::decode(&bundle.public_inputs[2..]).unwrap()).unwrap(),
        req.public_inputs()
    );
    assert_eq!(bundle.challenge, format!("0x{}", hex::encode(req.challenge)));

    // …and nothing private is in the output, the log, or on the wire.
    let json = serde_json::to_string(&bundle).unwrap();
    assert_no_leak("proof bundle", &json, &needles);
    assert_no_leak("log output", &log, &needles);
    let snap_seen = snap.seen.lock().unwrap().clone();
    let rpc_seen = rpc.seen.lock().unwrap().clone();
    assert_eq!(snap_seen.len(), 1, "exactly one whole-set download");
    assert!(snap_seen[0].starts_with("GET /v2/solvent_set/"));
    for r in snap_seen.iter().chain(rpc_seen.iter()) {
        assert_no_leak("network request", r, &needles);
    }
    assert!(log.contains("Published root confirmed"));

    // A retry reuses the cache: no second download.
    let (again, _) = go(&opts, "");
    again.unwrap();
    assert_eq!(snap.seen.lock().unwrap().len(), 1, "retry must not download the set again");

    // No witness scratch directory outlives the run.
    let pid = std::process::id().to_string();
    let leftovers: Vec<_> = std::fs::read_dir(std::env::temp_dir())
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| n.starts_with(&format!("zkpof-prove-{pid}-")))
        .collect();
    assert!(leftovers.is_empty(), "witness scratch dirs left behind: {leftovers:?}");
}

fn file_snapshot(w: &World, dir: &ScratchDir) -> String {
    let p: PathBuf = dir.path().join("set.zkpofss");
    std::fs::write(&p, &w.snapshot).unwrap();
    p.to_string_lossy().to_string()
}

#[test]
fn pasted_wallet_signature_and_non_member() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let w = world(6, 2);
    let dir = ScratchDir::new("test-sig").unwrap();
    let req = request(w.set.root(), 1, 2);
    let (_, _, sig) = sign_digest_with_key(&w.keys[0], &req.digest()).unwrap();
    // The 64-byte signature with each recovery byte: one recovers the member
    // (proof succeeds); the other recovers an unrelated key (not in the set).
    let mut outcomes = Vec::new();
    for v in [27u8, 28] {
        let mut s65 = [0u8; 65];
        s65[..64].copy_from_slice(&sig);
        s65[64] = v;
        // Exercise the interactive path for one of them.
        let (source, stdin) = if v == 27 {
            (SignatureSource::Prompt, format!("y\n0x{}\n", hex::encode(s65)))
        } else {
            (SignatureSource::Provided(s65), "y\n".to_string())
        };
        let opts = options(req.clone(), file_snapshot(&w, &dir), source, RootCheck::AcceptUnverified, &dir);
        let (r, log) = go(&opts, &stdin);
        assert!(log.contains("not checked against the chain"), "unverified root must warn");
        outcomes.push(r.map_err(|e| e.to_string()));
    }
    let ok = outcomes.iter().filter(|o| o.is_ok()).count();
    assert_eq!(ok, 1, "exactly one recovery byte belongs to the member: {outcomes:?}");
    let err = outcomes.iter().find_map(|o| o.as_ref().err()).unwrap();
    assert!(err.contains("not in this set"), "{err}");
}

#[test]
fn refuses_before_proving() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let w = world(5, 4);
    let dir = ScratchDir::new("test-refuse").unwrap();
    let key = w.keys[1];
    let base = request(w.set.root(), 3, 3);
    let snap = file_snapshot(&w, &dir);
    let run_with = |req: ProofRequest, snapshot: String, root: RootCheck, stdin: &str, tweak: &dyn Fn(&mut Options)| {
        let mut o = options(req, snapshot, SignatureSource::DevKey(key), root, &dir);
        tweak(&mut o);
        go(&o, stdin).0.map_err(|e| format!("{e:#}"))
    };
    let none = |_: &mut Options| {};

    // Control: the base case is accepted, so each refusal below has a cause.
    run_with(base.clone(), snap.clone(), RootCheck::AcceptUnverified, "y\n", &none).unwrap();

    // The user declines the unverified-root warning.
    let e = run_with(base.clone(), snap.clone(), RootCheck::AcceptUnverified, "n\n", &none).unwrap_err();
    assert!(e.contains("stopped at your request"), "{e}");

    // Chain publishes a different root for this epoch.
    let rpc = rpc_server([0x99; 32], false);
    let e = run_with(base.clone(), snap.clone(), RootCheck::Rpc(rpc.url.clone()), "", &none).unwrap_err();
    assert!(e.contains("NOT the root published on-chain"), "{e}");

    // Published root was revoked.
    let rpc = rpc_server(w.set.root(), true);
    let e = run_with(base.clone(), snap.clone(), RootCheck::Rpc(rpc.url.clone()), "", &none).unwrap_err();
    assert!(e.contains("revoked"), "{e}");

    // Request claims a chain the RPC endpoint is not on.
    let rpc = rpc_server(w.set.root(), false);
    let mut other_chain = base.clone();
    other_chain.chain_id = 1;
    let e = run_with(other_chain, snap.clone(), RootCheck::Rpc(rpc.url.clone()), "", &none).unwrap_err();
    assert!(e.contains("RPC endpoint is chain"), "{e}");

    // Expired request.
    let mut expired = base.clone();
    expired.expiry = now() - 1;
    let e = run_with(expired, snap.clone(), RootCheck::AcceptUnverified, "y\n", &none).unwrap_err();
    assert!(e.contains("expired"), "{e}");

    // Unexpected relying party.
    let mut rp = base.clone();
    rp.relying_party = "evil.example".into();
    let e = run_with(rp, snap.clone(), RootCheck::AcceptUnverified, "y\n", &none).unwrap_err();
    assert!(e.contains("expected 'bank.example'"), "{e}");

    // Snapshot whose entries were altered: it no longer hashes to the root.
    let mut tampered = w.snapshot.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    let p = dir.path().join("tampered.zkpofss");
    std::fs::write(&p, &tampered).unwrap();
    let e = run_with(base.clone(), p.to_string_lossy().to_string(), RootCheck::AcceptUnverified, "y\n", &none).unwrap_err();
    assert!(e.contains("does not hash to the request's set root"), "{e}");

    // Snapshot for another epoch.
    let other = snapshot::encode(&POLICY, EPOCH + 1, &w.set);
    let p = dir.path().join("other-epoch.zkpofss");
    std::fs::write(&p, &other).unwrap();
    let e = run_with(base.clone(), p.to_string_lossy().to_string(), RootCheck::AcceptUnverified, "y\n", &none).unwrap_err();
    assert!(e.contains("epoch"), "{e}");

    // Streak requirement not met (set streak is 4).
    let e = run_with(request(w.set.root(), 5, 4), snap.clone(), RootCheck::AcceptUnverified, "y\n", &none).unwrap_err();
    assert!(e.contains("the request needs 5"), "{e}");

    // Small anonymity set: warned, and declining stops the run.
    let e = run_with(base.clone(), snap.clone(), RootCheck::AcceptUnverified, "y\nn\n", &|o| o.min_anonymity = 100).unwrap_err();
    assert!(e.contains("stopped at your request"), "{e}");
}
