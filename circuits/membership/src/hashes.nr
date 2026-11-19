// Fixed-size SHA-256 and Keccak-256, written directly on the compression /
// permutation black boxes so every padding byte is a compile-time constant.

use std::hash::{keccakf1600, sha256_compression};

global SHA256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

// "zkpof-solvent-leaf-v2"
global LEAF_DOMAIN: [u8; 21] = [
    0x7a, 0x6b, 0x70, 0x6f, 0x66, 0x2d, 0x73, 0x6f, 0x6c, 0x76, 0x65, 0x6e, 0x74, 0x2d, 0x6c, 0x65,
    0x61, 0x66, 0x2d, 0x76, 0x32,
];

/// SHA256(left || right) for two 32-byte digests held as big-endian words.
/// 64 bytes of data = one full block, then one constant padding block.
pub fn node_hash(left: [u32; 8], right: [u32; 8]) -> [u32; 8] {
    let mut block = [0 as u32; 16];
    for i in 0..8 {
        block[i] = left[i];
        block[8 + i] = right[i];
    }
    let mid = sha256_compression(block, SHA256_IV);
    let mut pad = [0 as u32; 16];
    pad[0] = 0x80000000;
    pad[15] = 512; // message length in bits
    sha256_compression(pad, mid)
}

/// SHA256("zkpof-solvent-leaf-v2" || address || streak_be4): 45 bytes, one block.
pub fn leaf_hash(address: [u8; 20], streak: u32) -> [u32; 8] {
    let mut bytes = [0 as u8; 64];
    for i in 0..21 {
        bytes[i] = LEAF_DOMAIN[i];
    }
    for i in 0..20 {
        bytes[21 + i] = address[i];
    }
    let streak_be: [u8; 4] = (streak as Field).to_be_bytes();
    for i in 0..4 {
        bytes[41 + i] = streak_be[i];
    }
    bytes[45] = 0x80;
    // 45 bytes = 360 bits = 0x0168, big-endian in the last 8 bytes.
    bytes[62] = 0x01;
    bytes[63] = 0x68;

    let mut block = [0 as u32; 16];
    for i in 0..16 {
        block[i] = (bytes[4 * i] as u32) * 0x1000000
            + (bytes[4 * i + 1] as u32) * 0x10000
            + (bytes[4 * i + 2] as u32) * 0x100
            + (bytes[4 * i + 3] as u32);
    }
    sha256_compression(block, SHA256_IV)
}

/// keccak256(pk_x || pk_y)[12..32]. 64 bytes fit in one 136-byte rate block.
pub fn address_from_pubkey(pk_x: [u8; 32], pk_y: [u8; 32]) -> [u8; 20] {
    let mut state = [0 as u64; 25];
    // Lanes are little-endian 8-byte words.
    for lane in 0..4 {
        let mut x: u64 = 0;
        let mut y: u64 = 0;
        for b in 0..8 {
            x = x * 256 + (pk_x[8 * lane + 7 - b] as u64);
            y = y * 256 + (pk_y[8 * lane + 7 - b] as u64);
        }
        state[lane] = x;
        state[4 + lane] = y;
    }
    state[8] = 0x01; // pad10*1 start, message byte 64
    state[16] = 0x8000000000000000; // pad end, rate byte 135
    let out = keccakf1600(state);

    // Digest = lanes 0..4 little-endian; address = digest bytes 12..32.
    let mut address = [0 as u8; 20];
    let l1: [u8; 8] = (out[1] as Field).to_le_bytes();
    let l2: [u8; 8] = (out[2] as Field).to_le_bytes();
    let l3: [u8; 8] = (out[3] as Field).to_le_bytes();
    for i in 0..4 {
        address[i] = l1[4 + i];
    }
    for i in 0..8 {
        address[4 + i] = l2[i];
        address[12 + i] = l3[i];
    }
    address
}

/// A 256-bit digest as two big-endian 128-bit limbs [hi, lo].
pub fn words_to_limbs(words: [u32; 8]) -> [Field; 2] {
    let mut hi: Field = 0;
    let mut lo: Field = 0;
    for i in 0..4 {
        hi = hi * 0x100000000 + (words[i] as Field);
        lo = lo * 0x100000000 + (words[4 + i] as Field);
    }
    [hi, lo]
}
