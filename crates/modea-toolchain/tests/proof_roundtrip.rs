//! Proof-level tests against the pinned nargo + Barretenberg.
//!
//! These need the real tools. They fail (not skip) when the tools are
//! missing or the wrong version, so a green run always means proofs were
//! actually generated and verified.

use std::path::Path;
use std::process::Command;
use zk_pof_modea_core::mode_a::{
    address_from_pubkey, sign_digest_with_key, ModeAPublicInputs, ModeAWitness, MAX_DEPTH,
};
use zk_pof_common::solvent_set::{SolventEntry, SolventSet};
use zk_pof_modea_toolchain::{
    default_circuit_dir, embedded, ProofArtifacts, Toolchain, ZK_PROOF_LEN,
};

fn fixture(min_streak: u32) -> (ModeAWitness, ModeAPublicInputs) {
    let keys: Vec<[u8; 32]> = (1u8..=5).map(|n| [n; 32]).collect();
    let entries = keys
        .iter()
        .map(|k| {
            let (x, y, _) = sign_digest_with_key(k, &[1; 32]).unwrap();
            SolventEntry { address: address_from_pubkey(&x, &y), streak: 4 }
        })
        .collect();
    let set = SolventSet::from_entries(entries);
    let p = ModeAPublicInputs {
        request_digest: [0x5c; 32],
        solvent_set_root: set.root(),
        min_streak,
    };
    let (pk_x, pk_y, signature) = sign_digest_with_key(&keys[2], &p.request_digest).unwrap();
    let (index, streak, sibs) = set.path_for(&address_from_pubkey(&pk_x, &pk_y)).unwrap();
    let (siblings, depth) = ModeAWitness::pad_siblings(&sibs).unwrap();
    (
        ModeAWitness { pk_x, pk_y, signature, streak, leaf_index: index as u64, depth, siblings },
        p,
    )
}

fn proof() -> (Toolchain, ProofArtifacts, ModeAPublicInputs) {
    let tc = Toolchain::locate().expect("pinned nargo + bb must be installed");
    let (w, p) = fixture(4);
    let (art, _) = tc.prove_mode_a(&w, &p).expect("valid witness must prove");
    (tc, art, p)
}

#[test]
fn valid_proof_verifies_and_is_the_zk_flavour() {
    let (tc, art, p) = proof();
    assert_eq!(art.proof.len(), ZK_PROOF_LEN);
    assert_eq!(art.public_inputs, p.encode());
    assert!(tc.verify_mode_a(&art.proof, &p).unwrap());
}

/// Tampered public input → fails at verification (not at proving).
#[test]
fn every_tampered_public_input_fails_verification() {
    let (tc, art, p) = proof();
    // Negative control: the untampered statement verifies with this exact
    // proof, so each failure below is caused by the tampering alone.
    assert!(tc.verify_mode_a(&art.proof, &p).unwrap());

    let mut cases: Vec<(&str, ModeAPublicInputs)> = Vec::new();
    let mut t = p; t.request_digest[0] ^= 1; cases.push(("digest hi limb", t));
    let mut t = p; t.request_digest[31] ^= 1; cases.push(("digest lo limb", t));
    let mut t = p; t.solvent_set_root[0] ^= 1; cases.push(("root hi limb", t));
    let mut t = p; t.solvent_set_root[31] ^= 1; cases.push(("root lo limb", t));
    let mut t = p; t.min_streak += 1; cases.push(("min_streak raised", t));
    let mut t = p; t.min_streak -= 1; cases.push(("min_streak lowered", t));
    for (name, tampered) in cases {
        assert!(!tc.verify_mode_a(&art.proof, &tampered).unwrap(), "{name} must not verify");
    }
}

#[test]
fn tampered_proof_bytes_fail_verification() {
    let (tc, art, p) = proof();
    for offset in [0usize, 31, 500, 8000, ZK_PROOF_LEN - 1] {
        let mut bad = art.proof.clone();
        bad[offset] ^= 1;
        assert!(!tc.verify_mode_a(&bad, &p).unwrap(), "flip at {offset} must not verify");
    }
    assert!(!tc.verify_mode_a(&art.proof[..ZK_PROOF_LEN - 32], &p).unwrap(), "truncated");
}

#[test]
fn circuit_rejection_is_an_error_not_a_proof() {
    let tc = Toolchain::locate().unwrap();
    let (mut w, p) = fixture(4);
    w.streak += 1; // no longer the committed leaf
    assert!(tc.prove_mode_a(&w, &p).is_err());
    let (w, p) = fixture(5); // streak 4 < min 5
    assert!(tc.prove_mode_a(&w, &p).is_err());
}

/// Zero-knowledge must actually be on. A proof made with `--disable_zk` is a
/// different size and must be rejected by the verifier this project uses.
#[test]
fn non_zk_proof_is_rejected() {
    let tc = Toolchain::locate().unwrap();
    let (w, p) = fixture(4);
    let scratch = zk_pof_modea_toolchain::ScratchDir::new("nozk").unwrap();
    let dir = scratch.path().join("c");
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::write(dir.join("Nargo.toml"), embedded::NARGO_TOML).unwrap();
    std::fs::write(dir.join("src/main.nr"), embedded::MAIN_NR).unwrap();
    std::fs::write(dir.join("src/hashes.nr"), embedded::HASHES_NR).unwrap();
    std::fs::write(dir.join("Prover.toml"), w.to_prover_toml(&p)).unwrap();
    let witness = tc.execute(&dir, "Prover").unwrap().expect("valid");
    let vk = scratch.path().join("vk");
    std::fs::write(&vk, embedded::VK).unwrap();
    let out = scratch.path().join("out");
    let status = Command::new(&tc.bb)
        .args(["prove", "-s", "ultra_honk", "--disable_zk", "-b"])
        .arg(dir.join("target/zkpof_membership.json"))
        .arg("-w").arg(&witness).arg("-k").arg(&vk).arg("-o").arg(&out)
        .output()
        .unwrap();
    assert!(status.status.success(), "non-zk proving itself should work");
    let nozk = std::fs::read(out.join("proof")).unwrap();
    assert_ne!(nozk.len(), ZK_PROOF_LEN, "non-zk proofs have a different length");
    assert!(nozk.len() < ZK_PROOF_LEN);
    // Rejected by the length gate…
    assert!(!tc.verify_mode_a(&nozk, &p).unwrap());
    // …and by Barretenberg's ZK verifier itself, without our gate.
    assert!(!tc.verify(&vk, &out.join("proof"), &out.join("public_inputs")).unwrap());
}

/// The committed verification key must be what the pinned tools derive from
/// the committed sources — otherwise prover and verifier disagree silently.
#[test]
fn committed_vk_is_reproducible_from_sources() {
    let tc = Toolchain::locate().unwrap();
    let circuit = default_circuit_dir();
    let json = tc.compile(&circuit).unwrap();
    let scratch = zk_pof_modea_toolchain::ScratchDir::new("vk").unwrap();
    let vk = tc.write_vk(&json, scratch.path()).unwrap();
    assert_eq!(
        std::fs::read(vk).unwrap(),
        embedded::VK,
        "circuits/membership/vk/vk is stale: regenerate it with the pinned bb"
    );
    assert!(Path::new(&circuit.join("vk/vk")).exists());
}

#[test]
fn siblings_beyond_depth_do_not_change_acceptance() {
    let tc = Toolchain::locate().unwrap();
    let (mut w, p) = fixture(4);
    for lvl in w.depth as usize..MAX_DEPTH {
        w.siblings[lvl] = [0xa5; 32];
    }
    let (art, _) = tc.prove_mode_a(&w, &p).expect("inert siblings must not matter");
    assert!(tc.verify_mode_a(&art.proof, &p).unwrap());
}

#[test]
fn wrong_bb_binary_is_refused() {
    // `bb` is also Babashka's name; anything that is not the pinned
    // Barretenberg must be refused before it is used.
    let tc = Toolchain { nargo: Toolchain::locate().unwrap().nargo, bb: "/bin/echo".into() };
    assert!(tc.check_versions().is_err());
}

#[test]
fn verifier_needs_only_barretenberg() {
    let (_, art, p) = proof();
    let v = Toolchain::locate_verifier().unwrap();
    assert!(!v.nargo.exists(), "the verifier toolchain must not depend on nargo");
    assert!(v.verify_mode_a(&art.proof, &p).unwrap());
}
