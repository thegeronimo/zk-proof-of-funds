//! End-to-end tests of the Mode A verifier with REAL proofs.
//!
//! These need the pinned nargo + Barretenberg. They fail (not skip) when the
//! tools are missing, so a green run means proofs were generated and verified.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use zk_pof_modea_core::mode_a::{address_from_pubkey, sign_digest_with_key, ModeAWitness, ProofRequest};
use zk_pof_common::solvent_set::{SolventEntry, SolventSet};
use zk_pof_modea_toolchain::{ScratchDir, Toolchain, ZK_PROOF_LEN};
use zk_pof_modea_verifier::{
    account_field, builtin_approved_statements, router, AppState, Clock, Config, DemoHeaderAuthenticator,
    Provenance, RootRecord, RootSource, StaticRootSource, StaticRoots, Store, Submission, TierConfig, Verifier,
    VerifyError,
};

const T0: u64 = 1_800_000_000;
const REQUEST_TTL: u64 = 600;
const GRANT_TTL: u64 = 5_000;
const POLICY: [u8; 32] = [0x33; 32];
const CONFIG_HASH: [u8; 32] = [0x44; 32];
const ORACLE: [u8; 20] = [0x11; 20];
const EPOCH: u64 = 7;
const HEAD: u64 = 900;
const VALID_UNTIL: u64 = 1_000;
const GOLD: &str = "card-tier:gold";
const ALICE: &str = "acct-alice";
const BOB: &str = "acct-bob";
/// Wallet keys in the test solvent set (all with streak 4).
const WALLET: [u8; 32] = [3; 32];

struct TestClock(AtomicU64);

impl Clock for TestClock {
    fn now_unix(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

struct Env {
    verifier: Arc<Verifier>,
    roots: Arc<StaticRootSource>,
    clock: Arc<TestClock>,
    db: PathBuf,
    tc: Toolchain,
    set: SolventSet,
    _scratch: ScratchDir,
}

fn solvent_set() -> SolventSet {
    let entries = (1u8..=5)
        .map(|n| {
            let (x, y, _) = sign_digest_with_key(&[n; 32], &[1; 32]).unwrap();
            SolventEntry { address: address_from_pubkey(&x, &y), streak: 4 }
        })
        .collect();
    SolventSet::from_entries(entries)
}

fn base_config(db: &std::path::Path) -> Config {
    Config {
        relying_party: "bank.example".into(),
        chain_id: 1,
        oracle: ORACLE,
        sqlite_path: db.to_string_lossy().into_owned(),
        bind: "127.0.0.1:0".into(),
        list_source: Default::default(),
        roots_file: String::new(),
        log_file: String::new(),
            log_url: String::new(),
            log_cache_secs: 0,
        request_ttl_secs: REQUEST_TTL,
        tiers: vec![
            TierConfig {
                action: GOLD.into(),
                policy_id: POLICY,
                policy_config_hash: CONFIG_HASH,
                min_streak: 3,
                min_provenance: Provenance::BalancesProven,
                grant_ttl_secs: GRANT_TTL,
            },
            TierConfig {
                action: "card-tier:silver".into(),
                policy_id: POLICY,
                policy_config_hash: CONFIG_HASH,
                min_streak: 1,
                min_provenance: Provenance::OperatorAsserted,
                grant_ttl_secs: GRANT_TTL,
            },
        ],
        approved_statements: None,
    }
}

fn root_record(set: &SolventSet) -> RootRecord {
    RootRecord {
        root: set.root(),
        policy_id: POLICY,
        epoch: EPOCH,
        policy_config_hash: CONFIG_HASH,
        provenance: Provenance::BalancesProven,
        valid_until: VALID_UNTIL,
        revoked: false,
        finalized: true,
        chain_id: 1,
        oracle: ORACLE,
    }
}

fn env_with(edit: impl FnOnce(&mut Config)) -> Env {
    let tc = Toolchain::locate().expect("pinned nargo + bb must be installed for these tests");
    let scratch = ScratchDir::new("verifier-test").unwrap();
    let db = scratch.path().join("verifier.sqlite");
    let set = solvent_set();
    let roots = Arc::new(StaticRootSource::new(StaticRoots { head_block: HEAD, roots: vec![root_record(&set)] }));
    let clock = Arc::new(TestClock(AtomicU64::new(T0)));
    let mut cfg = base_config(&db);
    edit(&mut cfg);
    let verifier = Verifier::new(cfg, tc.clone(), roots.clone(), Store::open(&db).unwrap(), clock.clone())
        .expect("verifier must start with the approved toolchain");
    Env { verifier: Arc::new(verifier), roots, clock, db, tc, set, _scratch: scratch }
}

fn env() -> Env {
    env_with(|_| {})
}

impl Env {
    fn issue(&self, account: &str) -> ProofRequest {
        self.verifier.issue_request(account, GOLD).expect("issue").request
    }

    /// The customer's side: sign the request digest and prove membership.
    fn prove(&self, req: &ProofRequest, wallet: &[u8; 32]) -> Vec<u8> {
        let publics = req.public_inputs();
        let (pk_x, pk_y, signature) = sign_digest_with_key(wallet, &publics.request_digest).unwrap();
        let (index, streak, sibs) = self.set.path_for(&address_from_pubkey(&pk_x, &pk_y)).unwrap();
        let (siblings, depth) = ModeAWitness::pad_siblings(&sibs).unwrap();
        let w = ModeAWitness { pk_x, pk_y, signature, streak, leaf_index: index as u64, depth, siblings };
        let (art, _) = self.tc.prove_mode_a(&w, &publics).expect("a valid witness must prove");
        assert_eq!(art.proof.len(), ZK_PROOF_LEN);
        art.proof
    }

    fn submit(&self, account: &str, req: &ProofRequest, proof: &[u8]) -> Result<zk_pof_modea_verifier::Grant, VerifyError> {
        self.verifier.submit_proof(
            account,
            &Submission { challenge: req.challenge, proof: proof.to_vec(), public_inputs: None, action: None },
        )
    }

    fn sql(&self) -> rusqlite::Connection {
        let c = rusqlite::Connection::open(&self.db).unwrap();
        c.busy_timeout(std::time::Duration::from_secs(10)).unwrap();
        c
    }

    fn count(&self, sql: &str) -> i64 {
        self.sql().query_row(sql, [], |r| r.get(0)).unwrap()
    }

    fn used(&self, req: &ProofRequest) -> bool {
        self.sql()
            .query_row(
                "SELECT used_at IS NOT NULL FROM requests WHERE challenge = ?1",
                [hex::encode(req.challenge)],
                |r| r.get(0),
            )
            .unwrap()
    }

    /// Overwrite the stored request, simulating a tampered database row.
    fn store_request(&self, challenge: &[u8; 32], req: &ProofRequest) {
        let n = self
            .sql()
            .execute(
                "UPDATE requests SET request_json = ?1 WHERE challenge = ?2",
                rusqlite::params![serde_json::to_string(req).unwrap(), hex::encode(challenge)],
            )
            .unwrap();
        assert_eq!(n, 1);
    }

    fn set_statement_version(&self, req: &ProofRequest, v: u32) {
        let n = self
            .sql()
            .execute(
                "UPDATE requests SET statement_version = ?1 WHERE challenge = ?2",
                rusqlite::params![v, hex::encode(req.challenge)],
            )
            .unwrap();
        assert_eq!(n, 1);
    }
}

fn code<T: std::fmt::Debug>(r: Result<T, VerifyError>) -> &'static str {
    r.expect_err("must be rejected").code()
}

// ─── Happy path, grants ──────────────────────────────────────────────────────

#[test]
fn happy_path_issue_sign_prove_submit_grant() {
    let e = env();
    let req = e.issue(ALICE);
    assert_eq!(req.account, account_field(ALICE));
    assert_eq!((req.chain_id, req.oracle, req.policy_id, req.epoch), (1, ORACLE, POLICY, EPOCH));
    assert_eq!((req.solvent_set_root, req.min_streak, req.expiry), (e.set.root(), 3, T0 + REQUEST_TTL));
    assert_eq!((req.relying_party.as_str(), req.action.as_str()), ("bank.example", GOLD));

    let proof = e.prove(&req, &WALLET);
    assert!(!e.used(&req));
    let grant = e.submit(ALICE, &req, &proof).expect("valid proof must be granted");
    assert_eq!((grant.action.as_str(), grant.granted_at, grant.expires_at), (GOLD, T0, T0 + GRANT_TTL));
    assert!(e.used(&req));
    assert_eq!(e.count("SELECT COUNT(*) FROM grants"), 1);

    // The grant has its own lifetime: the root being revoked and expiring, and
    // the request expiring, do not touch it.
    e.roots.update(&POLICY, EPOCH, |r| r.revoked = true);
    e.roots.set_head_block(VALID_UNTIL + 1);
    e.clock.0.store(T0 + GRANT_TTL - 1, Ordering::SeqCst);
    let g = e.verifier.grants(ALICE).unwrap();
    assert_eq!(g.len(), 1);
    assert!(!g[0].expired);
    // After its own expiry it is shown as expired, not deleted.
    e.clock.0.store(T0 + GRANT_TTL, Ordering::SeqCst);
    let g = e.verifier.grants(ALICE).unwrap();
    assert_eq!(g.len(), 1);
    assert!(g[0].expired);
    assert_eq!(e.count("SELECT COUNT(*) FROM grants"), 1);
    // Another account sees nothing.
    assert!(e.verifier.grants(BOB).unwrap().is_empty());
}

#[test]
fn replay_of_a_used_challenge_is_rejected() {
    let e = env();
    let req = e.issue(ALICE);
    let proof = e.prove(&req, &WALLET);
    e.submit(ALICE, &req, &proof).expect("first submission");
    assert_eq!(code(e.submit(ALICE, &req, &proof)), "challenge_used");
    assert_eq!(e.count("SELECT COUNT(*) FROM grants"), 1);
}

#[test]
fn concurrent_submissions_of_one_proof_yield_exactly_one_grant() {
    const N: usize = 8;
    let e = env();
    let req = e.issue(ALICE);
    let proof = Arc::new(e.prove(&req, &WALLET));
    let barrier = Arc::new(Barrier::new(N));
    let handles: Vec<_> = (0..N)
        .map(|_| {
            let (v, proof, barrier, challenge) = (e.verifier.clone(), proof.clone(), barrier.clone(), req.challenge);
            std::thread::spawn(move || {
                barrier.wait();
                v.submit_proof(
                    ALICE,
                    &Submission { challenge, proof: proof.to_vec(), public_inputs: None, action: None },
                )
            })
        })
        .collect();
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let ok = results.iter().filter(|r| r.is_ok()).count();
    let used = results
        .iter()
        .filter(|r| matches!(r, Err(VerifyError::ChallengeUsed)))
        .count();
    assert_eq!(ok, 1, "exactly one submission may win: {results:?}");
    assert_eq!(used, N - 1, "every loser must be told the challenge is used: {results:?}");
    assert_eq!(e.count("SELECT COUNT(*) FROM grants"), 1);
    assert_eq!(e.verifier.grants(ALICE).unwrap().len(), 1);
}

// ─── Challenge / authorisation ───────────────────────────────────────────────

#[test]
fn right_proof_wrong_account_is_rejected() {
    let e = env();
    let req = e.issue(ALICE);
    let proof = e.prove(&req, &WALLET);
    assert_eq!(code(e.submit(BOB, &req, &proof)), "challenge_wrong_account");
    assert!(!e.used(&req));
    assert_eq!(e.count("SELECT COUNT(*) FROM grants"), 0);
    assert!(e.verifier.grants(BOB).unwrap().is_empty());
    // Control: the very same proof is good for the account it was issued to.
    e.submit(ALICE, &req, &proof).expect("alice's own proof");
    assert!(e.verifier.grants(BOB).unwrap().is_empty());
}

#[test]
fn expired_challenge_is_rejected_and_not_consumed() {
    let e = env();
    let req = e.issue(ALICE);
    let proof = e.prove(&req, &WALLET);
    e.clock.0.store(req.expiry + 1, Ordering::SeqCst);
    assert_eq!(code(e.submit(ALICE, &req, &proof)), "challenge_expired");
    assert!(!e.used(&req));
    assert_eq!(e.count("SELECT COUNT(*) FROM grants"), 0);
    // Control: at the last valid second the same proof is accepted, so the
    // rejection above was the clock and nothing was consumed.
    e.clock.0.store(req.expiry, Ordering::SeqCst);
    e.submit(ALICE, &req, &proof).expect("unexpired");
}

#[test]
fn proof_for_one_request_does_not_satisfy_another_challenge() {
    let e = env();
    let x = e.issue(ALICE);
    let y = e.issue(ALICE);
    assert_ne!(x.challenge, y.challenge);
    let proof_x = e.prove(&x, &WALLET);
    assert_eq!(code(e.submit(ALICE, &y, &proof_x)), "proof_invalid");
    assert!(!e.used(&y));
    assert!(!e.used(&x));
    assert_eq!(e.count("SELECT COUNT(*) FROM grants"), 0);
    e.submit(ALICE, &x, &proof_x).expect("proof for x against x");
}

#[test]
fn client_supplied_public_inputs_must_equal_the_recomputed_ones() {
    let e = env();
    let req = e.issue(ALICE);
    let proof = e.prove(&req, &WALLET);
    let good = req.public_inputs().encode();
    let sub = |pi: Vec<u8>| Submission {
        challenge: req.challenge,
        proof: proof.clone(),
        public_inputs: Some(pi),
        action: None,
    };
    let mut lower_streak = req.public_inputs();
    lower_streak.min_streak = 0;
    let mut flipped = good.clone();
    flipped[31] ^= 1;
    for (name, bad) in [
        ("lower min_streak", lower_streak.encode()),
        ("flipped digest bit", flipped),
        ("truncated", good[..good.len() - 1].to_vec()),
        ("empty", vec![]),
    ] {
        assert_eq!(code(e.verifier.submit_proof(ALICE, &sub(bad))), "public_inputs_mismatch", "{name}");
    }
    assert!(!e.used(&req));
    e.verifier.submit_proof(ALICE, &sub(good)).expect("byte-equal public inputs are accepted");
}

#[test]
fn garbage_and_wrong_length_proofs_are_rejected_without_consuming_the_challenge() {
    let e = env();
    let req = e.issue(ALICE);
    let proof = e.prove(&req, &WALLET);
    assert_eq!(code(e.submit(ALICE, &req, &[])), "proof_malformed");
    assert_eq!(code(e.submit(ALICE, &req, &proof[..ZK_PROOF_LEN - 1])), "proof_malformed");
    let mut long = proof.clone();
    long.push(0);
    assert_eq!(code(e.submit(ALICE, &req, &long)), "proof_malformed");
    assert_eq!(code(e.submit(ALICE, &req, &vec![0u8; ZK_PROOF_LEN])), "proof_invalid");
    let mut flipped = proof.clone();
    flipped[500] ^= 1;
    assert_eq!(code(e.submit(ALICE, &req, &flipped)), "proof_invalid");
    assert!(!e.used(&req));
    assert_eq!(e.count("SELECT COUNT(*) FROM grants"), 0);
    // The honest customer can still retry with the real proof.
    e.submit(ALICE, &req, &proof).expect("retry with the real proof");
}

// ─── Root, policy, provenance: re-read at verification time ──────────────────

#[test]
fn root_state_is_rechecked_at_verification_time() {
    let e = env();
    let req = e.issue(ALICE);
    let proof = e.prove(&req, &WALLET);
    let original = e.roots.entry(&POLICY, EPOCH).unwrap().unwrap();

    type Mutation = Box<dyn Fn(&mut RootRecord)>;
    let cases: Vec<(&str, &str, Mutation)> = vec![
        ("revoked after issuance", "root_revoked", Box::new(|r| r.revoked = true)),
        ("root changed for the epoch", "root_changed", Box::new(|r| r.root[0] ^= 1)),
        ("provenance downgraded", "provenance_too_low", Box::new(|r| r.provenance = Provenance::OperatorAsserted)),
        ("policy config hash differs", "policy_config_mismatch", Box::new(|r| r.policy_config_hash[5] ^= 1)),
        ("no longer final (reorg)", "root_not_final", Box::new(|r| r.finalized = false)),
        ("read from another chain", "wrong_eligibility_source", Box::new(|r| r.chain_id = 5)),
        ("read from another oracle", "wrong_eligibility_source", Box::new(|r| r.oracle[0] ^= 1)),
        ("valid_until moved into the past", "root_expired", Box::new(|r| r.valid_until = HEAD - 1)),
    ];
    for (name, want, mutate) in cases {
        assert!(e.roots.update(&POLICY, EPOCH, |r| mutate(r)));
        assert_eq!(code(e.submit(ALICE, &req, &proof)), want, "{name}");
        e.roots.upsert(original.clone());
    }

    // Expiry by chain progress: valid at head == validUntil, expired one block later.
    e.roots.set_head_block(VALID_UNTIL + 1);
    assert_eq!(code(e.submit(ALICE, &req, &proof)), "root_expired");
    e.roots.set_head_block(VALID_UNTIL);

    // Entry gone entirely.
    e.roots.update(&POLICY, EPOCH, |r| r.epoch = EPOCH + 1);
    assert_eq!(code(e.submit(ALICE, &req, &proof)), "root_not_found");
    e.roots.update(&POLICY, EPOCH + 1, |r| r.epoch = EPOCH);

    // None of the rejections consumed the challenge; with the original entry
    // back (at the last valid block) the same proof is granted.
    assert!(!e.used(&req));
    assert_eq!(e.count("SELECT COUNT(*) FROM grants"), 0);
    assert_eq!(e.roots.entry(&POLICY, EPOCH).unwrap().unwrap(), original);
    e.submit(ALICE, &req, &proof).expect("restored root");
}

// ─── Tampered stored request, statement approval ─────────────────────────────

#[test]
fn tampered_stored_request_and_unapproved_statement_are_rejected() {
    // Version 2 is "approved" in config but for a different verification key
    // than the one this build can verify with.
    let e = env_with(|cfg| {
        let mut approved = builtin_approved_statements();
        let mut v2 = approved[&1].clone();
        v2.vk_sha256 = "00".repeat(32);
        approved.insert(2, v2);
        cfg.approved_statements = Some(approved);
    });
    let req = e.issue(ALICE);
    let proof = e.prove(&req, &WALLET);

    type Tamper = Box<dyn Fn(&mut ProofRequest)>;
    let cases: Vec<(&str, &str, Tamper)> = vec![
        ("wrong chain id", "wrong_eligibility_source", Box::new(|r| r.chain_id = 5)),
        ("wrong oracle", "wrong_eligibility_source", Box::new(|r| r.oracle[19] ^= 1)),
        ("wrong relying party", "wrong_relying_party", Box::new(|r| r.relying_party = "evil.example".into())),
        ("min streak below tier", "streak_below_tier", Box::new(|r| r.min_streak = 2)),
        ("other policy", "policy_mismatch", Box::new(|r| r.policy_id[0] ^= 1)),
        ("unknown action", "unknown_action", Box::new(|r| r.action = "card-tier:platinum".into())),
        ("other account", "challenge_wrong_account", Box::new(|r| r.account[0] ^= 1)),
        ("unknown request schema", "statement_not_approved", Box::new(|r| r.schema_version = 2)),
        ("root swapped", "root_changed", Box::new(|r| r.solvent_set_root[0] ^= 1)),
        ("epoch swapped", "root_not_found", Box::new(|r| r.epoch += 1)),
    ];
    for (name, want, tamper) in cases {
        let mut t = req.clone();
        tamper(&mut t);
        e.store_request(&req.challenge, &t);
        assert_eq!(code(e.submit(ALICE, &req, &proof)), want, "{name}");
    }
    // A downgrade to a cheaper tier's action that passes every cheap check
    // still fails: the digest no longer matches what the wallet signed.
    let mut t = req.clone();
    t.action = "card-tier:silver".into();
    e.store_request(&req.challenge, &t);
    assert_eq!(code(e.submit(ALICE, &req, &proof)), "proof_invalid");
    e.store_request(&req.challenge, &req);

    // Statement version unknown to the approved table.
    e.set_statement_version(&req, 99);
    assert_eq!(code(e.submit(ALICE, &req, &proof)), "statement_not_approved");
    // Statement version approved, but under a vk this toolchain does not embed.
    e.set_statement_version(&req, 2);
    assert_eq!(code(e.submit(ALICE, &req, &proof)), "statement_not_approved");
    e.set_statement_version(&req, 1);

    // Claiming a different action than the request was issued for.
    let claim = |action: &str| Submission {
        challenge: req.challenge,
        proof: proof.clone(),
        public_inputs: None,
        action: Some(action.into()),
    };
    assert_eq!(code(e.verifier.submit_proof(ALICE, &claim("card-tier:silver"))), "action_mismatch");
    assert_eq!(code(e.submit(ALICE, &other_challenge(&req), &proof)), "unknown_challenge");

    assert!(!e.used(&req));
    assert_eq!(e.count("SELECT COUNT(*) FROM grants"), 0);
    e.verifier.submit_proof(ALICE, &claim(GOLD)).expect("untampered request, correct claim");
}

/// A request with a challenge the server never issued.
fn other_challenge(req: &ProofRequest) -> ProofRequest {
    let mut r = req.clone();
    r.challenge[0] ^= 1;
    r
}

#[test]
fn verifier_refuses_to_start_with_an_unapproved_toolchain() {
    let tc = Toolchain::locate().expect("pinned nargo + bb must be installed for these tests");
    let start = |edit: &dyn Fn(&mut Config)| {
        let scratch = ScratchDir::new("verifier-start").unwrap();
        let db = scratch.path().join("v.sqlite");
        let mut cfg = base_config(&db);
        edit(&mut cfg);
        let set = solvent_set();
        let roots = Arc::new(StaticRootSource::new(StaticRoots { head_block: HEAD, roots: vec![root_record(&set)] }));
        Verifier::new(cfg, tc.clone(), roots, Store::open(&db).unwrap(), Arc::new(TestClock(AtomicU64::new(T0))))
            .map(|_| ())
    };
    // Control: the built-in table, and the same table given explicitly, start.
    start(&|_| {}).expect("built-in approved table matches the linked toolchain");
    start(&|c| c.approved_statements = Some(builtin_approved_statements())).unwrap();

    let with = |f: &'static dyn Fn(&mut zk_pof_modea_verifier::ApprovedStatement)| {
        move |c: &mut Config| {
            let mut a = builtin_approved_statements();
            f(a.get_mut(&1).unwrap());
            c.approved_statements = Some(a);
        }
    };
    assert_eq!(code(start(&with(&|a| a.vk_sha256 = "ab".repeat(32)))), "statement_not_approved");
    assert_eq!(code(start(&with(&|a| a.bb_version = "0.0.1".into()))), "statement_not_approved");
    assert_eq!(code(start(&with(&|a| a.proof_system = "ultra_honk".into()))), "statement_not_approved");
    assert_eq!(code(start(&with(&|a| a.public_inputs_len = 128))), "statement_not_approved");
    assert_eq!(code(start(&with(&|a| a.request_schema_version = 2))), "statement_not_approved");
    assert_eq!(
        code(start(&|c| c.approved_statements = Some(Default::default()))),
        "statement_not_approved"
    );
}

// ─── Issuance ────────────────────────────────────────────────────────────────

#[test]
fn issuance_refuses_unknown_actions_and_unusable_roots() {
    let e = env();
    assert_eq!(code(e.verifier.issue_request(ALICE, "card-tier:platinum")), "unknown_action");
    assert_eq!(code(e.verifier.issue_request("", GOLD)), "unauthenticated");
    let a = e.issue(ALICE);
    let b = e.issue(ALICE);
    assert_ne!(a.challenge, b.challenge, "challenges are random");
    assert_ne!(a.challenge, [0u8; 32]);

    e.roots.update(&POLICY, EPOCH, |r| r.revoked = true);
    assert_eq!(code(e.verifier.issue_request(ALICE, GOLD)), "root_revoked");
    e.roots.update(&POLICY, EPOCH, |r| r.revoked = false);
    e.roots.set_head_block(VALID_UNTIL + 1);
    assert_eq!(code(e.verifier.issue_request(ALICE, GOLD)), "root_expired");
    e.roots.set_head_block(HEAD);
    e.roots.update(&POLICY, EPOCH, |r| r.provenance = Provenance::OperatorAsserted);
    assert_eq!(code(e.verifier.issue_request(ALICE, GOLD)), "provenance_too_low");
    // The silver tier accepts operator-asserted roots.
    e.verifier.issue_request(ALICE, "card-tier:silver").expect("silver");

    // "Latest" is the highest epoch.
    let mut next = root_record(&e.set);
    next.epoch = EPOCH + 1;
    e.roots.upsert(next);
    assert_eq!(e.issue(ALICE).epoch, EPOCH + 1);
}

// ─── Documented Mode A behaviour: no uniqueness ──────────────────────────────

#[test]
fn same_wallet_can_qualify_a_second_account() {
    let e = env();
    let req_a = e.issue(ALICE);
    let req_b = e.issue(BOB);
    let proof_a = e.prove(&req_a, &WALLET);
    let proof_b = e.prove(&req_b, &WALLET);
    e.submit(ALICE, &req_a, &proof_a).expect("first account");
    // Mode A has no nullifier: nothing links the two proofs to one wallet.
    e.submit(BOB, &req_b, &proof_b).expect("second account, same wallet");
    assert_eq!(e.verifier.grants(ALICE).unwrap().len(), 1);
    assert_eq!(e.verifier.grants(BOB).unwrap().len(), 1);
    assert_eq!(e.count("SELECT COUNT(*) FROM grants"), 2);
}

// ─── HTTP ────────────────────────────────────────────────────────────────────

async fn call(
    app: &axum::Router,
    method: &str,
    uri: &str,
    account: Option<&str>,
    body: Option<serde_json::Value>,
) -> (axum::http::StatusCode, serde_json::Value) {
    use tower::ServiceExt;
    let mut b = axum::http::Request::builder().method(method).uri(uri);
    if let Some(a) = account {
        b = b.header("x-account-id", a);
    }
    let req = match body {
        Some(v) => b
            .header("content-type", "application/json")
            .body(axum::body::Body::from(v.to_string()))
            .unwrap(),
        None => b.body(axum::body::Body::empty()).unwrap(),
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_issue_and_submit_through_the_router() {
    use axum::http::StatusCode;
    use serde_json::json;
    let e = env();
    let app = router(AppState { verifier: e.verifier.clone(), auth: Arc::new(DemoHeaderAuthenticator) });

    let (s, v) = call(&app, "POST", "/v1/requests", None, Some(json!({"action": GOLD}))).await;
    assert_eq!((s, v["error"]["code"].as_str()), (StatusCode::UNAUTHORIZED, Some("unauthenticated")));
    let (s, v) = call(&app, "POST", "/v1/requests", Some(ALICE), Some(json!({"action": "nope"}))).await;
    assert_eq!((s, v["error"]["code"].as_str()), (StatusCode::NOT_FOUND, Some("unknown_action")));

    let (s, v) = call(&app, "POST", "/v1/requests", Some(ALICE), Some(json!({"action": GOLD}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let req: ProofRequest = serde_json::from_value(v["request"].clone()).unwrap();
    assert_eq!(v["digest"], json!(format!("0x{}", hex::encode(req.digest()))));
    assert_eq!(v["typedData"], req.typed_data_json());
    assert_eq!(v["typedData"]["message"]["challenge"], v["request"]["challenge"]);
    assert_eq!(v["statementVersion"], json!(1));

    let proof = e.prove(&req, &WALLET);
    let hx = |b: &[u8]| format!("0x{}", hex::encode(b));
    let submission = json!({
        "challenge": hx(&req.challenge),
        "proof": hx(&proof),
        "publicInputs": hx(&req.public_inputs().encode()),
    });

    let (s, v) = call(&app, "POST", "/v1/proofs", Some(ALICE), Some(json!({"challenge": "zz", "proof": "0x"}))).await;
    assert_eq!((s, v["error"]["code"].as_str()), (StatusCode::BAD_REQUEST, Some("bad_request")));
    let (s, v) = call(&app, "POST", "/v1/proofs", Some(BOB), Some(submission.clone())).await;
    assert_eq!((s, v["error"]["code"].as_str()), (StatusCode::FORBIDDEN, Some("challenge_wrong_account")));

    let (s, v) = call(&app, "POST", "/v1/proofs", Some(ALICE), Some(submission.clone())).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["grant"]["action"], json!(GOLD));
    assert_eq!(v["grant"]["status"], json!("active"));
    assert_eq!(v["grant"]["expiresAt"], json!(T0 + GRANT_TTL));
    // No response carries proof bytes or anything wallet-related.
    assert!(!v.to_string().contains(&hex::encode(&proof[..16])));

    let (s, v) = call(&app, "POST", "/v1/proofs", Some(ALICE), Some(submission)).await;
    assert_eq!((s, v["error"]["code"].as_str()), (StatusCode::CONFLICT, Some("challenge_used")));

    let (s, v) = call(&app, "GET", "/v1/grants", Some(ALICE), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["grants"].as_array().unwrap().len(), 1);
    let (_, v) = call(&app, "GET", "/v1/grants", Some(BOB), None).await;
    assert_eq!(v["grants"].as_array().unwrap().len(), 0);
    e.clock.0.store(T0 + GRANT_TTL, Ordering::SeqCst);
    let (_, v) = call(&app, "GET", "/v1/grants", Some(ALICE), None).await;
    assert_eq!(v["grants"][0]["status"], json!("expired"));
}

// ─── Shipped example files ───────────────────────────────────────────────────

#[test]
fn example_config_and_roots_load_and_issue() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let cfg = Config::from_json_file(&dir.join("config.example.json")).expect("config.example.json");
    let roots = Arc::new(StaticRootSource::from_json_file(&dir.join("roots.example.json")).expect("roots.example.json"));
    let tc = Toolchain::locate().expect("pinned nargo + bb must be installed for these tests");
    let v = Verifier::new(cfg, tc, roots, Store::open_in_memory().unwrap(), Arc::new(TestClock(AtomicU64::new(T0))))
        .unwrap();
    for action in ["card-tier:gold", "card-tier:silver"] {
        v.issue_request(ALICE, action).unwrap_or_else(|e| panic!("{action}: {e}"));
    }
}

// ─── Prover ↔ verifier, real messages ───────────────────────────────────────

/// The standalone prover and this service exchange their actual wire
/// formats: the issue response goes into the prover unmodified, and the
/// prover's bundle is posted back unmodified.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn standalone_prover_round_trip_over_http() {
    use axum::http::StatusCode;
    use zk_pof_modea_prover::{parse_request, run, Options, RootCheck, SignatureSource};

    let e = env();
    let app = router(AppState { verifier: e.verifier.clone(), auth: Arc::new(DemoHeaderAuthenticator) });
    let (s, issued) = call(&app, "POST", "/v1/requests", Some(ALICE), Some(serde_json::json!({"action": GOLD}))).await;
    assert_eq!(s, StatusCode::OK, "{issued}");

    // Customer side: exactly the bytes the service returned.
    let request = parse_request(&issued.to_string()).expect("prover must accept the issue response");
    let dir = ScratchDir::new("roundtrip").unwrap();
    let snapshot = dir.path().join("set.zkpofss");
    std::fs::write(&snapshot, zk_pof_modea_core::snapshot::encode(&POLICY, EPOCH, &e.set)).unwrap();
    let opts = Options {
        request,
        snapshot: snapshot.to_string_lossy().to_string(),
        signature: SignatureSource::DevKey(WALLET),
        root_check: RootCheck::AcceptUnverified,
        cache_dir: dir.path().join("cache"),
        expected_relying_party: None,
        min_anonymity: 1,
        assume_yes: true,
    };
    let tc = e.tc.clone();
    let bundle = tokio::task::spawn_blocking(move || {
        let mut log = Vec::new();
        run(&opts, &tc, &mut std::io::Cursor::new(Vec::new()), &mut log).map(|(b, _)| b)
    })
    .await
    .unwrap()
    .expect("prover run");

    // Bank side: exactly the bytes the prover wrote.
    let body = serde_json::to_value(&bundle).unwrap();
    // Wrong account first: the bundle alone is not a bearer token.
    let (s, v) = call(&app, "POST", "/v1/proofs", Some(BOB), Some(body.clone())).await;
    assert_eq!((s, v["error"]["code"].as_str()), (StatusCode::FORBIDDEN, Some("challenge_wrong_account")), "{v}");
    let (s, v) = call(&app, "POST", "/v1/proofs", Some(ALICE), Some(body.clone())).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["grant"]["action"], serde_json::json!(GOLD));
    let (s, v) = call(&app, "POST", "/v1/proofs", Some(ALICE), Some(body.clone())).await;
    assert_eq!((s, v["error"]["code"].as_str()), (StatusCode::CONFLICT, Some("challenge_used")), "{v}");

    // A bundle claiming another statement version is refused.
    let (_, issued2) = call(&app, "POST", "/v1/requests", Some(ALICE), Some(serde_json::json!({"action": GOLD}))).await;
    let mut other = body.clone();
    other["challenge"] = issued2["request"]["challenge"].clone();
    other["statementVersion"] = serde_json::json!(2);
    let (s, v) = call(&app, "POST", "/v1/proofs", Some(ALICE), Some(other)).await;
    assert_ne!(s, StatusCode::OK, "{v}");
    assert_eq!(v["error"]["code"].as_str(), Some("statement_not_approved"), "{v}");
}

// ─── Staff API ───────────────────────────────────────────────────────────────

const STAFF_TOKEN: &str = "test-staff-token-0123456789abcdef";

async fn staff_call(
    app: &axum::Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    body: Option<serde_json::Value>,
) -> (axum::http::StatusCode, serde_json::Value) {
    use tower::ServiceExt;
    let mut b = axum::http::Request::builder().method(method).uri(uri);
    if let Some(t) = token {
        b = b.header("authorization", format!("Bearer {t}"));
    }
    let req = match body {
        Some(v) => b
            .header("content-type", "application/json")
            .body(axum::body::Body::from(v.to_string()))
            .unwrap(),
        None => b.body(axum::body::Body::empty()).unwrap(),
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null))
}

fn hx(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn staff_routes_need_the_token_and_are_absent_from_the_customer_router() {
    use axum::http::StatusCode;
    let e = env();
    let customer = router(AppState { verifier: e.verifier.clone(), auth: Arc::new(DemoHeaderAuthenticator) });
    let paths = ["/staff/v1/overview", "/staff/v1/policies", "/staff/v1/requirements", "/staff/v1/checks"];

    // Without `staff_router` merged in, the paths do not exist, with or
    // without a token and whatever account header is sent.
    for p in paths {
        let (s, _) = staff_call(&customer, "GET", p, Some(STAFF_TOKEN), None).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{p}");
        let (s, _) = call(&customer, "GET", p, Some(ALICE), None).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{p}");
    }

    let app = customer.merge(zk_pof_modea_verifier::staff_router(e.verifier.clone(), STAFF_TOKEN));
    for p in paths {
        for token in [None, Some("wrong"), Some(""), Some(&STAFF_TOKEN[..STAFF_TOKEN.len() - 1])] {
            let (s, v) = staff_call(&app, "GET", p, token, None).await;
            assert_eq!((s, v["error"]["code"].as_str()), (StatusCode::UNAUTHORIZED, Some("unauthenticated")), "{p}");
        }
        // A customer's account header is not staff authentication.
        let (s, _) = call(&app, "GET", p, Some(ALICE), None).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{p}");
        let (s, v) = staff_call(&app, "GET", p, Some(STAFF_TOKEN), None).await;
        assert_eq!(s, StatusCode::OK, "{p}: {v}");
    }
    for (method, p) in [("POST", "/staff/v1/requirements"), ("DELETE", "/staff/v1/requirements/x")] {
        let (s, _) = staff_call(&app, method, p, None, Some(serde_json::json!({}))).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{method} {p}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refusals_and_grants_are_logged_without_any_proof_material() {
    use axum::http::StatusCode;
    let e = env();
    let app = zk_pof_modea_verifier::staff_router(e.verifier.clone(), STAFF_TOKEN);

    let waiting = e.issue(BOB);
    let req = e.issue(ALICE);
    let proof = e.prove(&req, &WALLET);

    // A refusal: right length, wrong bytes.
    let mut wrong = proof.clone();
    wrong[100] ^= 1;
    assert_eq!(code(e.submit(ALICE, &req, &wrong)), "proof_invalid");
    let (_, v) = staff_call(&app, "GET", &format!("/staff/v1/checks/{}", hx(&req.challenge)), Some(STAFF_TOKEN), None).await;
    assert_eq!(v["check"]["status"], "refused", "{v}");
    assert_eq!(v["check"]["lastOutcome"], "proof_invalid");
    assert_eq!(v["check"]["attempts"], 1);
    assert_eq!(v["check"]["grant"], serde_json::Value::Null);

    // Then the real proof, then a replay.
    e.submit(ALICE, &req, &proof).expect("grant");
    assert_eq!(code(e.submit(ALICE, &req, &proof)), "challenge_used");
    // Someone else submitting it is logged against the challenge too.
    assert_eq!(code(e.submit(BOB, &req, &proof)), "challenge_wrong_account");

    let (s, v) = staff_call(&app, "GET", &format!("/staff/v1/checks/{}", hx(&req.challenge)), Some(STAFF_TOKEN), None).await;
    assert_eq!(s, StatusCode::OK);
    // A grant is not undone by later refused submissions.
    assert_eq!(v["check"]["status"], "confirmed", "{v}");
    assert_eq!(v["check"]["accountRef"], hx(&account_field(ALICE)));
    let outcomes: Vec<&str> = v["attempts"].as_array().unwrap().iter().map(|a| a["outcome"].as_str().unwrap()).collect();
    assert_eq!(outcomes, ["proof_invalid", "granted", "challenge_used", "challenge_wrong_account"]);
    assert_eq!(v["requirement"]["action"], GOLD);
    assert_eq!(v["listNow"]["epoch"], EPOCH);

    let (_, list) = staff_call(&app, "GET", "/staff/v1/checks", Some(STAFF_TOKEN), None).await;
    let checks = list["checks"].as_array().unwrap();
    assert_eq!(checks.len(), 2);
    let status_of = |r: &ProofRequest| {
        checks.iter().find(|c| c["challenge"] == hx(&r.challenge)).unwrap()["status"].as_str().unwrap().to_string()
    };
    assert_eq!(status_of(&req), "confirmed");
    assert_eq!(status_of(&waiting), "waiting");
    e.clock.0.store(T0 + REQUEST_TTL + 1, Ordering::SeqCst);
    let (_, list) = staff_call(&app, "GET", "/staff/v1/checks", Some(STAFF_TOKEN), None).await;
    let late = list["checks"].as_array().unwrap().iter().find(|c| c["challenge"] == hx(&waiting.challenge)).unwrap().clone();
    assert_eq!(late["status"], "expired");

    let (_, reqs) = staff_call(&app, "GET", "/staff/v1/requirements", Some(STAFF_TOKEN), None).await;
    let gold = reqs["requirements"].as_array().unwrap().iter().find(|r| r["action"] == GOLD).unwrap().clone();
    assert_eq!(gold["counts"], serde_json::json!({ "issued": 2, "confirmed": 1, "refused": 0, "turnedAway": 0 }));
    assert_eq!(gold["source"], "config");

    // The log table has exactly these columns, and nothing the staff API
    // returned, and nothing in the database file, contains proof bytes.
    let cols: Vec<String> = e
        .sql()
        .prepare("SELECT name FROM pragma_table_info('attempts')")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(cols, ["id", "challenge", "account", "outcome", "at"]);
    let _ = e.sql().query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()));
    let file = std::fs::read(&e.db).unwrap();
    for needle in [&proof[..24], hex::encode(&proof[..24]).as_bytes(), &wrong[90..114], hex::encode(&wrong[90..114]).as_bytes()] {
        assert!(!file.windows(needle.len()).any(|w| w == needle), "proof bytes found in the database file");
    }
    let said = format!("{v}{list}{reqs}");
    assert!(!said.contains(&hex::encode(&proof[..16])));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn staff_can_add_a_requirement_that_then_works_and_remove_it_again() {
    use axum::http::StatusCode;
    use serde_json::json;
    let e = env();
    let app = zk_pof_modea_verifier::staff_router(e.verifier.clone(), STAFF_TOKEN);
    const ACTION: &str = "loan:pre-approval";
    let body = |edit: &dyn Fn(&mut serde_json::Value)| {
        let mut v = json!({
            "action": ACTION,
            "label": "Loan pre-approval",
            "policyId": hx(&POLICY),
            "policyConfigHash": hx(&CONFIG_HASH),
            "minStreak": 2,
            "minProvenance": "balances_proven",
            "grantTtlSecs": 3600,
        });
        edit(&mut v);
        v
    };
    let post = |v: serde_json::Value| {
        let app = app.clone();
        async move { staff_call(&app, "POST", "/staff/v1/requirements", Some(STAFF_TOKEN), Some(v)).await }
    };

    // The policies offered are the ones the root source can see.
    let (_, v) = staff_call(&app, "GET", "/staff/v1/policies", Some(STAFF_TOKEN), None).await;
    assert_eq!(v["policies"].as_array().unwrap().len(), 1);
    assert_eq!(v["policies"][0]["policyId"], hx(&POLICY));
    assert_eq!(v["policies"][0]["policyConfigHash"], hx(&CONFIG_HASH));

    // Refused: a fingerprint that is not the published list's, a policy with
    // no list, an action the config file already defines, and bad fields.
    let (s, v) = post(body(&|v| v["policyConfigHash"] = json!(hx(&[0x45; 32])))).await;
    assert_eq!((s, v["error"]["code"].as_str()), (StatusCode::UNPROCESSABLE_ENTITY, Some("policy_config_mismatch")));
    let (_, v) = post(body(&|v| v["policyId"] = json!(hx(&[0x99; 32])))).await;
    assert_eq!(v["error"]["code"], "root_not_found");
    for edit in [
        (&|v: &mut serde_json::Value| v["action"] = json!(GOLD)) as &dyn Fn(&mut serde_json::Value),
        &|v| v["action"] = json!("has space"),
        &|v| v["action"] = json!(""),
        &|v| v["label"] = json!("  "),
        &|v| v["minStreak"] = json!(0),
        &|v| v["grantTtlSecs"] = json!(0),
        &|v| v["minProvenance"] = json!("nonsense"),
        &|v| v["extra"] = json!(1),
    ] {
        let (s, v) = post(body(edit)).await;
        assert_eq!((s, v["error"]["code"].as_str()), (StatusCode::BAD_REQUEST, Some("bad_request")), "{v}");
    }
    assert_eq!(code(e.verifier.issue_request(ALICE, ACTION)), "unknown_action");

    let (s, v) = post(body(&|_| {})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _) = post(body(&|_| {})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "a second one with the same action");

    // It issues and grants like a configured tier, under its own terms.
    let req = e.verifier.issue_request(ALICE, ACTION).expect("issue").request;
    assert_eq!((req.min_streak, req.action.as_str()), (2, ACTION));
    let proof = e.prove(&req, &WALLET);
    let grant = e.submit(ALICE, &req, &proof).expect("grant");
    assert_eq!((grant.action.as_str(), grant.expires_at), (ACTION, T0 + 3600));

    let (_, v) = staff_call(&app, "GET", "/staff/v1/requirements", Some(STAFF_TOKEN), None).await;
    let mine = v["requirements"].as_array().unwrap().iter().find(|r| r["action"] == ACTION).unwrap().clone();
    assert_eq!((mine["source"].as_str(), mine["label"].as_str()), (Some("staff"), Some("Loan pre-approval")));
    assert_eq!(mine["list"]["problem"], serde_json::Value::Null);
    assert_eq!(mine["counts"]["confirmed"], 1);

    // It survives a restart of the service on the same database.
    let again = Verifier::new(base_config(&e.db), e.tc.clone(), e.roots.clone(), Store::open(&e.db).unwrap(), e.clock.clone()).unwrap();
    again.issue_request(BOB, ACTION).expect("issue after restart");

    // Its list state follows the root: a revoked list is reported.
    assert!(e.roots.update(&POLICY, EPOCH, |r| r.revoked = true));
    let (_, v) = staff_call(&app, "GET", "/staff/v1/requirements", Some(STAFF_TOKEN), None).await;
    for r in v["requirements"].as_array().unwrap() {
        assert_eq!(r["list"]["problem"], "root_revoked");
    }
    // A customer refused a request leaves no challenge, but staff still see
    // it: which account reference, which requirement and why. An action that
    // is not a requirement is not recorded.
    assert_eq!(code(e.verifier.issue_request(BOB, ACTION)), "root_revoked");
    assert_eq!(code(e.verifier.issue_request(BOB, "no-such-requirement")), "unknown_action");
    let (_, v) = staff_call(&app, "GET", "/staff/v1/checks", Some(STAFF_TOKEN), None).await;
    let away = v["turnedAway"].as_array().unwrap();
    assert_eq!(away.len(), 1, "{v}");
    assert_eq!(
        (away[0]["accountRef"].as_str(), away[0]["action"].as_str(), away[0]["reason"].as_str()),
        (Some(hx(&account_field(BOB)).as_str()), Some(ACTION), Some("root_revoked"))
    );
    let (_, v) = staff_call(&app, "GET", "/staff/v1/requirements", Some(STAFF_TOKEN), None).await;
    let mine = v["requirements"].as_array().unwrap().iter().find(|r| r["action"] == ACTION).unwrap().clone();
    assert_eq!(mine["counts"]["turnedAway"], 1);
    assert!(e.roots.update(&POLICY, EPOCH, |r| r.revoked = false));

    // A configured tier cannot be removed here; a staff one can, once.
    let (s, _) = staff_call(&app, "DELETE", &format!("/staff/v1/requirements/{GOLD}"), Some(STAFF_TOKEN), None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    e.issue(ALICE);
    let outstanding = e.verifier.issue_request(ALICE, ACTION).unwrap().request;
    let outstanding_proof = e.prove(&outstanding, &WALLET);
    let (s, _) = staff_call(&app, "DELETE", &format!("/staff/v1/requirements/{ACTION}"), Some(STAFF_TOKEN), None).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = staff_call(&app, "DELETE", &format!("/staff/v1/requirements/{ACTION}"), Some(STAFF_TOKEN), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert_eq!(code(e.verifier.issue_request(ALICE, ACTION)), "unknown_action");
    // A request issued before the removal can no longer be completed, and
    // the grant already given is kept.
    assert_eq!(code(e.submit(ALICE, &outstanding, &outstanding_proof)), "unknown_action");
    assert!(!e.used(&outstanding));
    assert_eq!(e.verifier.grants(ALICE).unwrap().len(), 1);
}
