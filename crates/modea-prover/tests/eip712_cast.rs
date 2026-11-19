//! Cross-check our EIP-712 digest against an independent implementation.
//!
//! Foundry's `cast` signs the typed-data JSON we hand to wallets. If our
//! `ProofRequest::digest()` matches what `cast` hashed, recovering the signer
//! from cast's signature over *our* digest yields the signing key's address.
//! Any mismatch in the type string, field order or encoding recovers some
//! other address.
//!
//! Skipped (with a message) when `cast` is not installed, unless
//! `ZKPOF_REQUIRE_CAST=1`, which CI sets so the check cannot silently vanish.

use std::process::Command;
use zk_pof_modea_core::mode_a::{address_from_pubkey, recover_signer, ProofRequest};

// Anvil's first default account: a public, well-known test key.
const TEST_KEY: &str = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
const TEST_ADDR: &str = "f39fd6e51aad88f6f4ce6ab8827279cfffb92266";

fn cast() -> Option<std::path::PathBuf> {
    let home = std::env::var_os("HOME")?;
    let candidate = std::path::Path::new(&home).join(".foundry/bin/cast");
    if candidate.exists() {
        return Some(candidate);
    }
    Command::new("cast").arg("--version").output().ok().map(|_| "cast".into())
}

#[test]
fn digest_matches_foundry_typed_data_hashing() {
    let Some(cast) = cast() else {
        assert!(
            std::env::var_os("ZKPOF_REQUIRE_CAST").is_none(),
            "ZKPOF_REQUIRE_CAST is set but `cast` is not installed"
        );
        eprintln!("SKIPPED: `cast` not installed; EIP-712 cross-check did not run");
        return;
    };
    let requests = [
        ProofRequest {
            schema_version: 1,
            chain_id: 1,
            oracle: [0x11; 20],
            relying_party: "bank.example".into(),
            account: [0x22; 32],
            action: "card-tier:gold".into(),
            policy_id: [0x33; 32],
            epoch: 7,
            solvent_set_root: [0x44; 32],
            min_streak: 3,
            challenge: [0x55; 32],
            expiry: 1_800_000_000,
        },
        // Large and awkward values: max integers, non-ASCII and empty strings.
        ProofRequest {
            schema_version: u32::MAX,
            chain_id: u64::MAX,
            oracle: [0xff; 20],
            relying_party: "bänk — пример".into(),
            account: [0x00; 32],
            action: String::new(),
            policy_id: [0xfe; 32],
            epoch: u64::MAX,
            solvent_set_root: [0x01; 32],
            min_streak: u32::MAX,
            challenge: [0xab; 32],
            expiry: u64::MAX,
        },
    ];
    let dir = zk_pof_modea_toolchain::ScratchDir::new("cast").unwrap();
    for (i, req) in requests.iter().enumerate() {
        let file = dir.path().join(format!("typed-{i}.json"));
        std::fs::write(&file, serde_json::to_string(&req.typed_data_json()).unwrap()).unwrap();
        let out = Command::new(&cast)
            .args(["wallet", "sign", "--private-key", TEST_KEY, "--data", "--from-file"])
            .arg(&file)
            .output()
            .unwrap();
        assert!(out.status.success(), "cast failed: {}", String::from_utf8_lossy(&out.stderr));
        let sig_hex = String::from_utf8(out.stdout).unwrap();
        let sig: [u8; 65] = hex::decode(sig_hex.trim().trim_start_matches("0x"))
            .unwrap()
            .try_into()
            .expect("65-byte signature");
        let (x, y, _) = recover_signer(&req.digest(), &sig).unwrap();
        assert_eq!(
            hex::encode(address_from_pubkey(&x, &y)),
            TEST_ADDR,
            "request {i}: our EIP-712 digest differs from the one cast signed"
        );
    }
}
