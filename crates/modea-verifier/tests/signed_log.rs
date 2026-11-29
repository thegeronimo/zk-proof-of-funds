//! The verifier reading lists from a publisher-signed log instead of a
//! contract. One REAL proof is generated and verified; needs the pinned
//! nargo + Barretenberg, and fails (not skips) without them.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use zk_pof_common::solvent_set::{SolventEntry, SolventSet};
use zk_pof_modea_core::mode_a::{address_from_pubkey, sign_digest_with_key, ModeAWitness, ProofRequest};
use zk_pof_modea_core::signed_log::{address_of_key, Entry, ListLog, LogWriter, PolicyDoc};
use zk_pof_modea_toolchain::{ScratchDir, Toolchain, ZK_PROOF_LEN};
use zk_pof_modea_verifier::{
    Clock, Config, ListClock, ListSource, Provenance, RootSource, SignedLogRootSource, Store, Submission, TierConfig,
    Verifier, VerifyError,
};

const T0: u64 = 1_800_000_000;
const CHAIN: u64 = 1;
const POLICY: [u8; 32] = [0x33; 32];
const PUBLISHER_KEY: [u8; 32] = [0x51; 32];
const WALLET: [u8; 32] = [3; 32];
const GOLD: &str = "card-tier:gold";
const STRICT: &str = "card-tier:proven-only";
const ALICE: &str = "acct-alice";
/// The first list lasts this long; requests last longer, so a list can run
/// out while a request is still open.
const LIST_LIFE: u64 = 300;
const REQUEST_TTL: u64 = 600;

struct TestClock(AtomicU64);

impl Clock for TestClock {
    fn now_unix(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// A log held in memory, so a test can append to it or swap it out.
#[derive(Default)]
struct MemLog(Mutex<Vec<Entry>>);

impl ListLog for MemLog {
    fn read(&self) -> anyhow::Result<Vec<Entry>> {
        Ok(self.0.lock().unwrap().clone())
    }
}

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

fn solvent_set() -> SolventSet {
    let entries = (1u8..=5)
        .map(|n| {
            let (x, y, _) = sign_digest_with_key(&[n; 32], &[1; 32]).unwrap();
            SolventEntry { address: address_from_pubkey(&x, &y), streak: 4 }
        })
        .collect();
    SolventSet::from_entries(entries)
}

struct Env {
    verifier: Verifier,
    log: Arc<MemLog>,
    writer: LogWriter,
    clock: Arc<TestClock>,
    tc: Toolchain,
    set: SolventSet,
    _scratch: ScratchDir,
}

impl Env {
    fn new() -> Self {
        let tc = Toolchain::locate().expect("pinned nargo + bb must be installed for these tests");
        let scratch = ScratchDir::new("verifier-signed-log").unwrap();
        let db = scratch.path().join("verifier.sqlite");
        let set = solvent_set();
        let publisher = address_of_key(&PUBLISHER_KEY).unwrap();

        let mut writer = LogWriter::new(CHAIN, PUBLISHER_KEY, vec![]).unwrap();
        writer.policy(T0 - 100, POLICY, doc()).unwrap();
        writer.list(T0 - 50, POLICY, 7, set.root(), set.len() as u32, 21_050_400, T0 + LIST_LIFE).unwrap();
        let log = Arc::new(MemLog(Mutex::new(writer.entries.clone())));

        let clock = Arc::new(TestClock(AtomicU64::new(T0)));
        let roots = Arc::new(SignedLogRootSource::new(log.clone(), CHAIN, publisher, clock.clone()));
        let tier = |action: &str, min_provenance| TierConfig {
            action: action.into(),
            policy_id: POLICY,
            policy_config_hash: doc().config_hash(),
            min_streak: 3,
            min_provenance,
            grant_ttl_secs: 5_000,
        };
        let cfg = Config {
            relying_party: "bank.example".into(),
            chain_id: CHAIN,
            // The source address is the publisher key's.
            oracle: publisher,
            sqlite_path: db.to_string_lossy().into_owned(),
            bind: "127.0.0.1:0".into(),
            list_source: ListSource::SignedLog,
            roots_file: String::new(),
            log_file: String::new(),
            log_url: String::new(),
            log_cache_secs: 0,
            request_ttl_secs: REQUEST_TTL,
            tiers: vec![tier(GOLD, Provenance::OperatorAsserted), tier(STRICT, Provenance::BalancesProven)],
            approved_statements: None,
        };
        let verifier = Verifier::new(cfg, tc.clone(), roots, Store::open(&db).unwrap(), clock.clone()).unwrap();
        Env { verifier, log, writer, clock, tc, set, _scratch: scratch }
    }

    fn publish(&self) {
        *self.log.0.lock().unwrap() = self.writer.entries.clone();
    }

    fn issue(&self) -> ProofRequest {
        self.verifier.issue_request(ALICE, GOLD).expect("issue").request
    }

    fn prove(&self, req: &ProofRequest) -> Vec<u8> {
        let publics = req.public_inputs();
        let (pk_x, pk_y, signature) = sign_digest_with_key(&WALLET, &publics.request_digest).unwrap();
        let (index, streak, sibs) = self.set.path_for(&address_from_pubkey(&pk_x, &pk_y)).unwrap();
        let (siblings, depth) = ModeAWitness::pad_siblings(&sibs).unwrap();
        let w = ModeAWitness { pk_x, pk_y, signature, streak, leaf_index: index as u64, depth, siblings };
        self.tc.prove_mode_a(&w, &publics).expect("a valid witness must prove").0.proof
    }

    fn submit(&self, req: &ProofRequest, proof: Vec<u8>) -> Result<zk_pof_modea_verifier::Grant, VerifyError> {
        self.verifier.submit_proof(ALICE, &Submission { challenge: req.challenge, proof, public_inputs: None, action: None })
    }
}

/// A proof-sized blob. Enough for refusals that happen before the proof is
/// looked at, which is every list check.
fn dummy() -> Vec<u8> {
    vec![0u8; ZK_PROOF_LEN]
}

fn code<T: std::fmt::Debug>(r: Result<T, VerifyError>) -> &'static str {
    r.expect_err("must be rejected").code()
}

#[test]
fn a_real_proof_is_granted_against_a_signed_list_and_every_list_failure_is_refused() {
    let mut env = Env::new();
    let publisher = address_of_key(&PUBLISHER_KEY).unwrap();

    // The request names the publisher's address where a contract's would be.
    let req = env.issue();
    assert_eq!(req.oracle, publisher);
    assert_eq!(req.chain_id, CHAIN);
    assert_eq!(req.solvent_set_root, env.set.root());
    assert_eq!(req.epoch, 7);

    // Staff are told the clock is time, and what the policy requires.
    let overview = env.verifier.staff_overview().unwrap();
    assert_eq!(overview["listClock"], "unix");
    assert_eq!(overview["headBlock"], T0);
    let policies = env.verifier.staff_policies().unwrap();
    assert_eq!(policies["policies"][0]["provenance"], "operator_asserted");
    assert_eq!(policies["policies"][0]["policy"]["thresholdWei"], "10000000000");
    assert_eq!(policies["policies"][0]["policy"]["rootTTLBlocks"], 50400);

    // A real proof is accepted, once.
    let proof = env.prove(&req);
    let grant = env.submit(&req, proof.clone()).expect("a valid proof against a signed list must be granted");
    assert_eq!(grant.action, GOLD);
    assert_eq!(code(env.submit(&req, proof)), "challenge_used");

    // A signed list is the publisher's word: a requirement that wants proven
    // balances cannot be met by it.
    assert_eq!(code(env.verifier.issue_request(ALICE, STRICT)), "provenance_too_low");

    // The list runs out by TIME while the request is still open.
    let open = env.issue();
    env.clock.0.store(T0 + LIST_LIFE + 1, Ordering::SeqCst);
    assert_eq!(code(env.submit(&open, dummy())), "root_expired");
    assert_eq!(code(env.verifier.issue_request(ALICE, GOLD)), "root_expired");

    // A new list is picked up without a restart.
    let fresh = SolventSet::from_entries(env.set.entries().iter().map(|e| SolventEntry { streak: e.streak + 1, ..*e }).collect());
    let now = T0 + LIST_LIFE + 10;
    env.clock.0.store(now, Ordering::SeqCst);
    env.writer.list(now, POLICY, 8, fresh.root(), fresh.len() as u32, 21_057_600, now + 10_000).unwrap();
    env.publish();
    let req8 = env.issue();
    assert_eq!((req8.epoch, req8.solvent_set_root), (8, fresh.root()));

    // Withdrawn between the request and the proof: refused.
    env.writer.withdraw(now + 1, POLICY, 8).unwrap();
    env.publish();
    assert_eq!(code(env.submit(&req8, dummy())), "root_revoked");
    assert_eq!(code(env.verifier.issue_request(ALICE, GOLD)), "root_revoked");

    // A log cut short, hiding the withdrawal, is refused outright: this
    // service already read the longer one.
    let full = env.writer.entries.clone();
    *env.log.0.lock().unwrap() = full[..full.len() - 1].to_vec();
    assert_eq!(code(env.submit(&req8, dummy())), "internal");
    assert_eq!(code(env.verifier.issue_request(ALICE, GOLD)), "internal");

    // An edited entry breaks the log for everything.
    let mut edited = full.clone();
    if let Entry::List(l) = &mut edited[1] {
        l.valid_until += 1_000_000;
    }
    *env.log.0.lock().unwrap() = edited;
    assert_eq!(code(env.verifier.issue_request(ALICE, GOLD)), "internal");
}

#[test]
fn a_log_by_another_key_is_not_a_source_and_the_clock_is_time() {
    let clock = Arc::new(TestClock(AtomicU64::new(T0)));
    let mut writer = LogWriter::new(CHAIN, PUBLISHER_KEY, vec![]).unwrap();
    writer.policy(T0 - 100, POLICY, doc()).unwrap();
    writer.list(T0 - 50, POLICY, 7, [0x77; 32], 5, 1, T0 + 100).unwrap();
    let log = Arc::new(MemLog(Mutex::new(writer.entries.clone())));

    let other = address_of_key(&[0x52; 32]).unwrap();
    let wrong = SignedLogRootSource::new(log.clone(), CHAIN, other, clock.clone());
    assert!(wrong.load().is_err(), "signed by a different key");
    assert!(wrong.latest(&POLICY).is_err());
    let wrong_chain = SignedLogRootSource::new(log.clone(), CHAIN + 1, address_of_key(&PUBLISHER_KEY).unwrap(), clock.clone());
    assert!(wrong_chain.load().is_err(), "signed for a different chain");

    let right = SignedLogRootSource::new(log, CHAIN, address_of_key(&PUBLISHER_KEY).unwrap(), clock);
    assert_eq!(right.clock(), ListClock::UnixTime);
    assert_eq!(right.head_block().unwrap(), T0);
    let rec = right.latest(&POLICY).unwrap().unwrap();
    assert_eq!(rec.provenance, Provenance::OperatorAsserted);
    assert_eq!(rec.valid_until, T0 + 100);
    assert!(rec.finalized && !rec.revoked);
    assert_eq!(right.policies().unwrap(), vec![POLICY]);
    assert_eq!(right.policy_doc(&POLICY).unwrap(), Some(doc()));
    assert!(right.entry(&POLICY, 6).unwrap().is_none());
}
