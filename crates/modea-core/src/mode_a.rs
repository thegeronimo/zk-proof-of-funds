//! Mode A membership statement — the reference for `circuits/membership/`.
//!
//! Mode A proves that a wallet authorised one specific request and that its
//! address is in the committed solvent set with a sufficient streak. It needs
//! only an ordinary wallet signature: no secret key is exported and there is
//! no nullifier (so no uniqueness — see the implementation spec).
//!
//! ```text
//! Private:  pk (x, y), signature (r, s), streak, leaf_index, depth, siblings
//! Public:   requestDigest (2 x 128-bit limbs), solventSetRoot (2 limbs),
//!           minStreak
//!
//! 1. signature verifies under pk for requestDigest, s normalised low
//! 2. address = keccak256(pk_x || pk_y)[12..32]
//! 3. streak >= minStreak
//! 4. leaf = SHA256("zkpof-solvent-leaf-v2" || address || streak_be4)
//! 5. MerkleVerify(leaf, leaf_index, siblings[..depth]) == solventSetRoot
//! 6. depth <= MAX_DEPTH and leaf_index < 2^depth
//! ```
//!
//! Rule 6 is deliberately stricter than `zk_pof_common::merkle::verify_proof`, which
//! ignores index bits above the path length. A single-entry set has depth 0
//! (root == leaf) and only `leaf_index == 0` is accepted. The empty-set
//! sentinel root has no members, so no witness exists for it.
//!
//! The circuit does not hash the request: the EIP-712 digest is a public
//! input and the relying party recomputes it from the request it issued.

use zk_pof_common::solvent_set;
use anyhow::{bail, ensure, Result};
use k256::ecdsa::signature::hazmat::PrehashVerifier;
use k256::ecdsa::{Signature, VerifyingKey};
use k256::EncodedPoint;
use serde::{Deserialize, Serialize};
use tiny_keccak::{Hasher, Keccak};

/// Compile-time tree depth of the circuit. 2^24 ≈ 16.7M entries.
pub const MAX_DEPTH: usize = 24;

/// Version of the Mode A statement (circuit semantics + public-input schema).
/// The verifier maps this to an approved proof system and verification key.
pub const STATEMENT_VERSION: u32 = 1;

/// `ProofRequest.schemaVersion` for the layout below.
pub const REQUEST_SCHEMA_VERSION: u32 = 1;

/// EIP-712 domain name / version.
pub const EIP712_NAME: &str = "ZK Proof of Funds";
pub const EIP712_VERSION: &str = "1";

/// Fixed text shown by the wallet. Part of the signed struct, so a request
/// without it produces a different digest.
pub const NOTICE: &str =
    "Signing proves you control a wallet in the published set. It does not move funds or approve any transaction.";

const DOMAIN_TYPE: &str =
    "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)";
const REQUEST_TYPE: &str = "ProofRequest(uint32 schemaVersion,string relyingParty,bytes32 account,string action,bytes32 policyId,uint64 epoch,bytes32 solventSetRoot,uint32 minStreak,bytes32 challenge,uint64 expiry,string notice)";

pub(crate) fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut k = Keccak::v256();
    let mut out = [0u8; 32];
    k.update(data);
    k.finalize(&mut out);
    out
}

pub(crate) fn word_u64(v: u64) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&v.to_be_bytes());
    w
}

mod hex32 {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer, const N: usize>(v: &[u8; N], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&format!("0x{}", hex::encode(v)))
    }
    pub fn deserialize<'de, D: Deserializer<'de>, const N: usize>(d: D) -> Result<[u8; N], D::Error> {
        let s = String::deserialize(d)?;
        let bytes = hex::decode(s.trim_start_matches("0x")).map_err(serde::de::Error::custom)?;
        bytes
            .try_into()
            .map_err(|_| serde::de::Error::custom(format!("expected {N} bytes")))
    }
}

/// What the relying party asks the wallet to authorise. Signed as EIP-712
/// typed data; the domain binds the source chain and the `SolventSetOracle`
/// deployment the root was read from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProofRequest {
    pub schema_version: u32,
    /// Chain the solvent-set oracle lives on (EIP-712 domain `chainId`).
    pub chain_id: u64,
    /// `SolventSetOracle` deployment (EIP-712 domain `verifyingContract`).
    #[serde(with = "hex32")]
    pub oracle: [u8; 20],
    /// Relying-party identifier, e.g. its domain name.
    pub relying_party: String,
    /// Opaque identifier of the authenticated customer account.
    #[serde(with = "hex32")]
    pub account: [u8; 32],
    /// What a successful proof unlocks, e.g. `card-tier:gold`.
    pub action: String,
    #[serde(with = "hex32")]
    pub policy_id: [u8; 32],
    pub epoch: u64,
    #[serde(with = "hex32")]
    pub solvent_set_root: [u8; 32],
    pub min_streak: u32,
    /// One-time challenge issued by the relying party.
    #[serde(with = "hex32")]
    pub challenge: [u8; 32],
    /// Unix time (seconds) after which the request is void.
    pub expiry: u64,
}

impl ProofRequest {
    pub fn domain_separator(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(160);
        buf.extend_from_slice(&keccak256(DOMAIN_TYPE.as_bytes()));
        buf.extend_from_slice(&keccak256(EIP712_NAME.as_bytes()));
        buf.extend_from_slice(&keccak256(EIP712_VERSION.as_bytes()));
        buf.extend_from_slice(&word_u64(self.chain_id));
        let mut addr = [0u8; 32];
        addr[12..].copy_from_slice(&self.oracle);
        buf.extend_from_slice(&addr);
        keccak256(&buf)
    }

    pub fn struct_hash(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(12 * 32);
        buf.extend_from_slice(&keccak256(REQUEST_TYPE.as_bytes()));
        buf.extend_from_slice(&word_u64(self.schema_version as u64));
        buf.extend_from_slice(&keccak256(self.relying_party.as_bytes()));
        buf.extend_from_slice(&self.account);
        buf.extend_from_slice(&keccak256(self.action.as_bytes()));
        buf.extend_from_slice(&self.policy_id);
        buf.extend_from_slice(&word_u64(self.epoch));
        buf.extend_from_slice(&self.solvent_set_root);
        buf.extend_from_slice(&word_u64(self.min_streak as u64));
        buf.extend_from_slice(&self.challenge);
        buf.extend_from_slice(&word_u64(self.expiry));
        buf.extend_from_slice(&keccak256(NOTICE.as_bytes()));
        keccak256(&buf)
    }

    /// The EIP-712 digest the wallet signs: `keccak256(0x1901 || domain || struct)`.
    pub fn digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(66);
        buf.extend_from_slice(&[0x19, 0x01]);
        buf.extend_from_slice(&self.domain_separator());
        buf.extend_from_slice(&self.struct_hash());
        keccak256(&buf)
    }

    /// The `eth_signTypedData_v4` payload for this request.
    pub fn typed_data_json(&self) -> serde_json::Value {
        let h = |b: &[u8]| format!("0x{}", hex::encode(b));
        serde_json::json!({
            "types": {
                "EIP712Domain": [
                    {"name": "name", "type": "string"},
                    {"name": "version", "type": "string"},
                    {"name": "chainId", "type": "uint256"},
                    {"name": "verifyingContract", "type": "address"}
                ],
                "ProofRequest": [
                    {"name": "schemaVersion", "type": "uint32"},
                    {"name": "relyingParty", "type": "string"},
                    {"name": "account", "type": "bytes32"},
                    {"name": "action", "type": "string"},
                    {"name": "policyId", "type": "bytes32"},
                    {"name": "epoch", "type": "uint64"},
                    {"name": "solventSetRoot", "type": "bytes32"},
                    {"name": "minStreak", "type": "uint32"},
                    {"name": "challenge", "type": "bytes32"},
                    {"name": "expiry", "type": "uint64"},
                    {"name": "notice", "type": "string"}
                ]
            },
            "primaryType": "ProofRequest",
            "domain": {
                "name": EIP712_NAME,
                "version": EIP712_VERSION,
                // Decimal strings for 64-bit values: JSON numbers above 2^53 lose
                // precision in JavaScript wallets.
                "chainId": self.chain_id.to_string(),
                "verifyingContract": h(&self.oracle)
            },
            "message": {
                "schemaVersion": self.schema_version,
                "relyingParty": self.relying_party,
                "account": h(&self.account),
                "action": self.action,
                "policyId": h(&self.policy_id),
                "epoch": self.epoch.to_string(),
                "solventSetRoot": h(&self.solvent_set_root),
                "minStreak": self.min_streak,
                "challenge": h(&self.challenge),
                "expiry": self.expiry.to_string(),
                "notice": NOTICE
            }
        })
    }

    /// The public inputs a proof for this request must carry.
    pub fn public_inputs(&self) -> ModeAPublicInputs {
        ModeAPublicInputs {
            request_digest: self.digest(),
            solvent_set_root: self.solvent_set_root,
            min_streak: self.min_streak,
        }
    }
}

/// Number of public-input field elements.
pub const NUM_PUBLIC_INPUTS: usize = 5;
/// Serialized size: five 32-byte big-endian field elements.
pub const PUBLIC_INPUTS_LEN: usize = NUM_PUBLIC_INPUTS * 32;

/// Public inputs of the Mode A circuit.
///
/// Wire format (the Barretenberg `public_inputs` file): five 32-byte
/// big-endian field elements, in order `digest_hi, digest_lo, root_hi,
/// root_lo, min_streak`. A 32-byte value is split into two 128-bit limbs:
/// `hi` = bytes 0..16, `lo` = bytes 16..32, each read big-endian.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModeAPublicInputs {
    pub request_digest: [u8; 32],
    pub solvent_set_root: [u8; 32],
    pub min_streak: u32,
}

impl ModeAPublicInputs {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![0u8; PUBLIC_INPUTS_LEN];
        out[16..32].copy_from_slice(&self.request_digest[..16]);
        out[48..64].copy_from_slice(&self.request_digest[16..]);
        out[80..96].copy_from_slice(&self.solvent_set_root[..16]);
        out[112..128].copy_from_slice(&self.solvent_set_root[16..]);
        out[156..160].copy_from_slice(&self.min_streak.to_be_bytes());
        out
    }

    /// Strict decode: wrong length or any non-canonical limb is an error.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() == PUBLIC_INPUTS_LEN,
            "public inputs must be {PUBLIC_INPUTS_LEN} bytes, got {}",
            bytes.len()
        );
        let zero = |r: std::ops::Range<usize>| bytes[r].iter().all(|b| *b == 0);
        ensure!(
            zero(0..16) && zero(32..48) && zero(64..80) && zero(96..112) && zero(128..156),
            "public input limb out of range"
        );
        let mut request_digest = [0u8; 32];
        request_digest[..16].copy_from_slice(&bytes[16..32]);
        request_digest[16..].copy_from_slice(&bytes[48..64]);
        let mut solvent_set_root = [0u8; 32];
        solvent_set_root[..16].copy_from_slice(&bytes[80..96]);
        solvent_set_root[16..].copy_from_slice(&bytes[112..128]);
        let min_streak = u32::from_be_bytes(bytes[156..160].try_into().unwrap());
        Ok(Self { request_digest, solvent_set_root, min_streak })
    }
}

/// Private inputs of the Mode A circuit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModeAWitness {
    pub pk_x: [u8; 32],
    pub pk_y: [u8; 32],
    /// `r || s`, big-endian, `s` normalised low.
    pub signature: [u8; 64],
    pub streak: u32,
    pub leaf_index: u64,
    /// Number of active levels; `siblings[depth..]` are ignored.
    pub depth: u8,
    pub siblings: [[u8; 32]; MAX_DEPTH],
}

impl ModeAWitness {
    /// Pad a leaf-to-root sibling list to `MAX_DEPTH`.
    pub fn pad_siblings(siblings: &[[u8; 32]]) -> Result<([[u8; 32]; MAX_DEPTH], u8)> {
        ensure!(siblings.len() <= MAX_DEPTH, "path deeper than MAX_DEPTH ({MAX_DEPTH})");
        let mut out = [[0u8; 32]; MAX_DEPTH];
        out[..siblings.len()].copy_from_slice(siblings);
        Ok((out, siblings.len() as u8))
    }

    /// Render as the circuit's `Prover.toml`.
    pub fn to_prover_toml(&self, publics: &ModeAPublicInputs) -> String {
        fn bytes(b: &[u8]) -> String {
            let items: Vec<String> = b.iter().map(|x| x.to_string()).collect();
            format!("[{}]", items.join(", "))
        }
        fn limb(b: &[u8]) -> String {
            format!("\"0x{}\"", hex::encode(b))
        }
        let words: Vec<String> = self
            .siblings
            .iter()
            .map(|s| {
                let w: Vec<String> = s
                    .chunks(4)
                    .map(|c| u32::from_be_bytes(c.try_into().unwrap()).to_string())
                    .collect();
                format!("[{}]", w.join(", "))
            })
            .collect();
        format!(
            "pk_x = {}\npk_y = {}\nsignature = {}\nstreak = {}\nleaf_index = {}\ndepth = {}\nsiblings = [{}]\nrequest_digest = [{}, {}]\nsolvent_set_root = [{}, {}]\nmin_streak = {}\n",
            bytes(&self.pk_x),
            bytes(&self.pk_y),
            bytes(&self.signature),
            self.streak,
            self.leaf_index,
            self.depth,
            words.join(", "),
            limb(&publics.request_digest[..16]),
            limb(&publics.request_digest[16..]),
            limb(&publics.solvent_set_root[..16]),
            limb(&publics.solvent_set_root[16..]),
            publics.min_streak,
        )
    }
}

/// `keccak256(pk_x || pk_y)[12..32]`.
pub fn address_from_pubkey(pk_x: &[u8; 32], pk_y: &[u8; 32]) -> [u8; 20] {
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(pk_x);
    buf[32..].copy_from_slice(pk_y);
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&keccak256(&buf)[12..]);
    addr
}

/// Public key and low-s signature for a digest, from a raw key. Test vectors
/// and local development only: customers sign in their own wallet and the
/// prover uses [`recover_signer`].
pub fn sign_digest_with_key(sk: &[u8; 32], digest: &[u8; 32]) -> Result<([u8; 32], [u8; 32], [u8; 64])> {
    use k256::ecdsa::signature::hazmat::PrehashSigner;
    let sk = k256::ecdsa::SigningKey::from_slice(sk)
        .map_err(|_| anyhow::anyhow!("invalid secret key"))?;
    let sig: Signature = sk
        .sign_prehash(digest)
        .map_err(|_| anyhow::anyhow!("signing failed"))?;
    let sig = sig.normalize_s().unwrap_or(sig);
    let (x, y) = pubkey_coordinates(sk.verifying_key());
    Ok((x, y, sig.to_bytes().into()))
}

fn pubkey_coordinates(vk: &VerifyingKey) -> ([u8; 32], [u8; 32]) {
    let enc = vk.to_encoded_point(false);
    let mut x = [0u8; 32];
    let mut y = [0u8; 32];
    x.copy_from_slice(&enc.as_bytes()[1..33]);
    y.copy_from_slice(&enc.as_bytes()[33..65]);
    (x, y)
}

/// Recover the signer's public key from a 65-byte wallet signature
/// (`r || s || v`, `v` in {0, 1, 27, 28}) and return it with the signature
/// normalised to low-s, as the circuit requires.
pub fn recover_signer(digest: &[u8; 32], sig65: &[u8; 65]) -> Result<([u8; 32], [u8; 32], [u8; 64])> {
    let v = match sig65[64] {
        0 | 27 => 0u8,
        1 | 28 => 1u8,
        other => bail!("unsupported signature recovery byte {other}"),
    };
    let mut sig = Signature::from_slice(&sig65[..64])
        .map_err(|_| anyhow::anyhow!("signature r/s out of range"))?;
    let mut rec = v;
    if let Some(low) = sig.normalize_s() {
        sig = low;
        rec ^= 1;
    }
    let rid = k256::ecdsa::RecoveryId::from_byte(rec).expect("0 or 1");
    let vk = VerifyingKey::recover_from_prehash(digest, &sig, rid)
        .map_err(|_| anyhow::anyhow!("could not recover a public key from the signature"))?;
    let (x, y) = pubkey_coordinates(&vk);
    Ok((x, y, sig.to_bytes().into()))
}

/// Execute the Mode A statement natively. `Ok(())` iff the circuit must
/// accept this witness for these public inputs.
pub fn execute_mode_a_statement(w: &ModeAWitness, p: &ModeAPublicInputs) -> Result<()> {
    // 1. Signature under pk for the digest; pk on curve; s low.
    let point = EncodedPoint::from_affine_coordinates(&w.pk_x.into(), &w.pk_y.into(), false);
    let vk = VerifyingKey::from_encoded_point(&point)
        .map_err(|_| anyhow::anyhow!("public key is not a valid curve point"))?;
    // Round-trip guards against any non-canonical coordinate encoding.
    ensure!(pubkey_coordinates(&vk) == (w.pk_x, w.pk_y), "non-canonical public key encoding");
    let sig = Signature::from_slice(&w.signature)
        .map_err(|_| anyhow::anyhow!("signature r/s out of range"))?;
    ensure!(sig.normalize_s().is_none(), "signature s is not normalised low");
    vk.verify_prehash(&p.request_digest, &sig)
        .map_err(|_| anyhow::anyhow!("signature does not verify"))?;

    // 2. Address.
    let address = address_from_pubkey(&w.pk_x, &w.pk_y);

    // 3. Streak gate.
    ensure!(w.streak >= p.min_streak, "streak below minimum");

    // 6. Depth and index bounds (stricter than merkle::verify_proof).
    let depth = w.depth as usize;
    ensure!(depth <= MAX_DEPTH, "depth exceeds MAX_DEPTH");
    ensure!(w.leaf_index < (1u64 << depth), "leaf_index out of range for depth");

    // 4 + 5. Leaf and Merkle path.
    if !solvent_set::verify_solvent_membership(
        &address,
        w.streak,
        w.leaf_index as usize,
        &w.siblings[..depth],
        &p.solvent_set_root,
    ) {
        bail!("merkle path does not reach the solvent-set root");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use zk_pof_common::solvent_set::{SolventEntry, SolventSet};
    use k256::ecdsa::signature::hazmat::PrehashSigner;
    use k256::ecdsa::SigningKey;

    pub(crate) fn sample_request(root: [u8; 32], min_streak: u32) -> ProofRequest {
        ProofRequest {
            schema_version: REQUEST_SCHEMA_VERSION,
            chain_id: 1,
            oracle: [0x11; 20],
            relying_party: "bank.example".into(),
            account: [0x22; 32],
            action: "card-tier:gold".into(),
            policy_id: [0x33; 32],
            epoch: 7,
            solvent_set_root: root,
            min_streak,
            challenge: [0x44; 32],
            expiry: 1_800_000_000,
        }
    }

    fn key(n: u8) -> (SigningKey, [u8; 32], [u8; 32], [u8; 20]) {
        let sk = SigningKey::from_slice(&[n; 32]).unwrap();
        let (x, y) = pubkey_coordinates(sk.verifying_key());
        let a = address_from_pubkey(&x, &y);
        (sk, x, y, a)
    }

    fn valid(n_members: u8, min_streak: u32) -> (ModeAWitness, ModeAPublicInputs) {
        let keys: Vec<_> = (1..=n_members).map(key).collect();
        let set = SolventSet::from_entries(
            keys.iter().map(|k| SolventEntry { address: k.3, streak: 5 }).collect(),
        );
        let (sk, x, y, a) = &keys[0];
        let req = sample_request(set.root(), min_streak);
        let p = req.public_inputs();
        let sig: Signature = sk.sign_prehash(&p.request_digest).unwrap();
        let sig = sig.normalize_s().unwrap_or(sig);
        let (index, streak, sibs) = set.path_for(a).unwrap();
        let (siblings, depth) = ModeAWitness::pad_siblings(&sibs).unwrap();
        let w = ModeAWitness {
            pk_x: *x,
            pk_y: *y,
            signature: sig.to_bytes().into(),
            streak,
            leaf_index: index as u64,
            depth,
            siblings,
        };
        (w, p)
    }

    #[test]
    fn accepts_valid_witnesses_across_set_sizes() {
        for n in [1u8, 2, 3, 4, 5, 8, 9] {
            let (w, p) = valid(n, 5);
            execute_mode_a_statement(&w, &p).unwrap_or_else(|e| panic!("n={n}: {e}"));
        }
    }

    #[test]
    fn single_entry_set_has_depth_zero() {
        let (w, p) = valid(1, 1);
        assert_eq!(w.depth, 0);
        execute_mode_a_statement(&w, &p).unwrap();
        let mut bad = w.clone();
        bad.leaf_index = 1;
        assert!(execute_mode_a_statement(&bad, &p).is_err());
    }

    #[test]
    fn rejects_index_bits_above_depth_unlike_merkle_verify() {
        let (w, p) = valid(4, 1);
        let mut bad = w.clone();
        bad.leaf_index += 1 << w.depth;
        // The legacy verifier tolerates this; Mode A must not.
        let addr = address_from_pubkey(&w.pk_x, &w.pk_y);
        assert!(solvent_set::verify_solvent_membership(
            &addr,
            bad.streak,
            bad.leaf_index as usize,
            &bad.siblings[..bad.depth as usize],
            &p.solvent_set_root
        ));
        assert!(execute_mode_a_statement(&bad, &p).is_err());
    }

    #[test]
    fn rejects_high_s_wrong_key_low_streak_and_tampering() {
        let (w, p) = valid(5, 5);

        // High-s twin of a valid signature.
        let mut high = w.clone();
        let sig = Signature::from_slice(&w.signature).unwrap();
        let (r, s) = (sig.r(), sig.s());
        let flipped = Signature::from_scalars(*r, -*s).unwrap();
        high.signature = flipped.to_bytes().into();
        assert!(execute_mode_a_statement(&high, &p).is_err());

        // Another member's key with this member's signature.
        let (_, x2, y2, _) = key(2);
        let mut other = w.clone();
        other.pk_x = x2;
        other.pk_y = y2;
        assert!(execute_mode_a_statement(&other, &p).is_err());

        // Streak below the minimum, and a lied-about streak.
        let mut p_hi = p;
        p_hi.min_streak = 6;
        assert!(execute_mode_a_statement(&w, &p_hi).is_err());
        let mut lied = w.clone();
        lied.streak = 6;
        assert!(execute_mode_a_statement(&lied, &p).is_err());

        // Sibling tampering inside the active depth fails; beyond it is inert.
        let mut sib = w.clone();
        sib.siblings[0][0] ^= 1;
        assert!(execute_mode_a_statement(&sib, &p).is_err());
        let mut inert = w.clone();
        inert.siblings[MAX_DEPTH - 1] = [0xff; 32];
        execute_mode_a_statement(&inert, &p).unwrap();

        // Off-curve public key.
        let mut off = w.clone();
        off.pk_y[31] ^= 1;
        assert!(execute_mode_a_statement(&off, &p).is_err());

        let mut deep = w.clone();
        deep.depth = (MAX_DEPTH + 1) as u8;
        assert!(execute_mode_a_statement(&deep, &p).is_err());
    }

    #[test]
    fn recover_signer_handles_both_s_forms_and_v_encodings() {
        let (sk, x, y, _) = key(3);
        let digest = [0x5a; 32];
        let (sig, rid) = sk.sign_prehash_recoverable(&digest).unwrap();
        for v_base in [0u8, 27] {
            let mut s65 = [0u8; 65];
            s65[..64].copy_from_slice(&sig.to_bytes());
            s65[64] = v_base + rid.to_byte();
            let (rx, ry, low) = recover_signer(&digest, &s65).unwrap();
            assert_eq!((rx, ry), (x, y));
            assert!(Signature::from_slice(&low).unwrap().normalize_s().is_none());
            // The high-s twin (v flipped) recovers the same key and normalises.
            let twin = Signature::from_scalars(*sig.r(), -*sig.s()).unwrap();
            let mut t65 = [0u8; 65];
            t65[..64].copy_from_slice(&twin.to_bytes());
            t65[64] = v_base + (rid.to_byte() ^ 1);
            let (tx, ty, tlow) = recover_signer(&digest, &t65).unwrap();
            assert_eq!((tx, ty), (x, y));
            assert_eq!(tlow, low);
        }
        let mut bad = [0u8; 65];
        bad[64] = 5;
        assert!(recover_signer(&digest, &bad).is_err());
    }

    #[test]
    fn digest_changes_with_every_field() {
        let base = sample_request([9; 32], 3);
        let d = base.digest();
        let mut variants = vec![];
        let mut r = base.clone(); r.schema_version += 1; variants.push(r);
        let mut r = base.clone(); r.chain_id += 1; variants.push(r);
        let mut r = base.clone(); r.oracle[0] ^= 1; variants.push(r);
        let mut r = base.clone(); r.relying_party.push('x'); variants.push(r);
        let mut r = base.clone(); r.account[0] ^= 1; variants.push(r);
        let mut r = base.clone(); r.action.push('x'); variants.push(r);
        let mut r = base.clone(); r.policy_id[0] ^= 1; variants.push(r);
        let mut r = base.clone(); r.epoch += 1; variants.push(r);
        let mut r = base.clone(); r.solvent_set_root[0] ^= 1; variants.push(r);
        let mut r = base.clone(); r.min_streak += 1; variants.push(r);
        let mut r = base.clone(); r.challenge[0] ^= 1; variants.push(r);
        let mut r = base.clone(); r.expiry += 1; variants.push(r);
        for v in variants {
            assert_ne!(v.digest(), d, "{v:?}");
        }
    }

    #[test]
    fn public_inputs_round_trip_and_reject_noncanonical() {
        let p = sample_request([0xab; 32], 77).public_inputs();
        let enc = p.encode();
        assert_eq!(enc.len(), PUBLIC_INPUTS_LEN);
        assert_eq!(ModeAPublicInputs::decode(&enc).unwrap(), p);
        let mut bad = enc.clone();
        bad[0] = 1;
        assert!(ModeAPublicInputs::decode(&bad).is_err());
        assert!(ModeAPublicInputs::decode(&enc[1..]).is_err());
    }

    #[test]
    fn request_json_round_trips() {
        let r = sample_request([1; 32], 2);
        let s = serde_json::to_string(&r).unwrap();
        assert_eq!(serde_json::from_str::<ProofRequest>(&s).unwrap(), r);
    }
}
