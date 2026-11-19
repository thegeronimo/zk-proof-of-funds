// Mode A membership circuit. Reference: crates/modea-core/src/mode_a.rs
// (`execute_mode_a_statement`). The two must accept exactly the same
// witnesses; `zkpof-modea-vectors` checks that differentially.
//
// Statement: a wallet key signed `request_digest`, and the address of that
// same key is a leaf of the SHA-256 tree committed by `solvent_set_root`,
// with a committed streak of at least `min_streak`.
//
// This package's source has no unconstrained functions. Everything is built
// from three black boxes (ECDSA secp256k1, the SHA-256 compression function,
// Keccak-f[1600]) plus stdlib byte/bit decompositions. Those decompositions
// compile to hints, each followed by range checks and a recomposition
// assert.

mod hashes;

use hashes::{address_from_pubkey, leaf_hash, node_hash, words_to_limbs};

pub global MAX_DEPTH: u32 = 24;

fn main(
    // Private witness.
    pk_x: [u8; 32],
    pk_y: [u8; 32],
    signature: [u8; 64],
    streak: u32,
    leaf_index: u32,
    depth: u8,
    siblings: [[u32; 8]; MAX_DEPTH],
    // Public inputs. A 32-byte value is two big-endian 128-bit limbs [hi, lo].
    request_digest: pub [Field; 2],
    solvent_set_root: pub [Field; 2],
    min_streak: pub u32,
) {
    // 1. The wallet signed this request. `to_be_bytes` also range-checks each
    //    public limb to 128 bits, so the digest has one encoding.
    let hi: [u8; 16] = request_digest[0].to_be_bytes();
    let lo: [u8; 16] = request_digest[1].to_be_bytes();
    let mut digest = [0 as u8; 32];
    for i in 0..16 {
        digest[i] = hi[i];
        digest[16 + i] = lo[i];
    }
    // Tested, not assumed: high-s signatures, r = 0, s = 0 and a public key
    // off the curve yield no valid proof, both in the witness solver (the
    // negative vectors) and in Barretenberg's constraints
    // (scripts/bb_tamper.py). Whether Barretenberg rejects an off-curve key
    // by a dedicated check or only because no signature verifies under it
    // has not been established; see README "Open items".
    assert(
        std::ecdsa_secp256k1::verify_signature(pk_x, pk_y, signature, digest),
        "signature does not verify",
    );

    // 2. Address of the same key that verified the signature.
    let address = address_from_pubkey(pk_x, pk_y);

    // 3. Streak gate.
    assert(streak >= min_streak, "streak below minimum");

    // 4. Leaf commitment.
    let mut current = leaf_hash(address, streak);

    // 5 + 6. Merkle path. All MAX_DEPTH levels are hashed; levels at or above
    //    `depth` are discarded, so their siblings cannot affect the result,
    //    and their index bits must be zero (leaf_index < 2^depth).
    assert(depth as u32 <= MAX_DEPTH, "depth exceeds MAX_DEPTH");
    let index_bits: [u1; MAX_DEPTH] = (leaf_index as Field).to_le_bits();
    for i in 0..MAX_DEPTH {
        let active = i < depth as u32;
        let right_side = index_bits[i] == 1;
        if !active {
            assert(!right_side, "leaf_index out of range for depth");
        }
        let sibling = siblings[i];
        let mut left = current;
        let mut right = sibling;
        if right_side {
            left = sibling;
            right = current;
        }
        let parent = node_hash(left, right);
        if active {
            current = parent;
        }
    }

    let root = words_to_limbs(current);
    assert(root[0] == solvent_set_root[0], "root mismatch");
    assert(root[1] == solvent_set_root[1], "root mismatch");
}
