// Synchronous SHA-256 specialised for the two shapes the solvent-set tree
// hashes, working on big-endian 32-bit words so no byte shuffling happens in
// the hot loop (~2.6 million hashes for a 1.3M-entry set):
//   - leaf: SHA256("zkpof-solvent-leaf-v2" || address(20) || streak_be4)  (45 bytes, one block)
//   - node: SHA256(left(32) || right(32))                                 (64 bytes, two blocks)
// Own code; no dependency. Checked against known vectors and the Rust reference in the tests.

const K = new Int32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

const IV = new Int32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

const W = new Int32Array(64);
const H = new Int32Array(8);

/** Process the block in W[0..16], updating H in place. */
function compress(): void {
  for (let i = 16; i < 64; i++) {
    const a = W[i - 15] as number;
    const b = W[i - 2] as number;
    const s0 = ((a >>> 7) | (a << 25)) ^ ((a >>> 18) | (a << 14)) ^ (a >>> 3);
    const s1 = ((b >>> 17) | (b << 15)) ^ ((b >>> 19) | (b << 13)) ^ (b >>> 10);
    W[i] = ((W[i - 16] as number) + s0 + (W[i - 7] as number) + s1) | 0;
  }
  let a = H[0] as number, b = H[1] as number, c = H[2] as number, d = H[3] as number;
  let e = H[4] as number, f = H[5] as number, g = H[6] as number, h = H[7] as number;
  for (let i = 0; i < 64; i++) {
    const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
    const ch = (e & f) ^ (~e & g);
    const t1 = (h + S1 + ch + (K[i] as number) + (W[i] as number)) | 0;
    const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
    const maj = (a & b) ^ (a & c) ^ (b & c);
    const t2 = (S0 + maj) | 0;
    h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
  }
  H[0] = (H[0] as number) + a | 0; H[1] = (H[1] as number) + b | 0;
  H[2] = (H[2] as number) + c | 0; H[3] = (H[3] as number) + d | 0;
  H[4] = (H[4] as number) + e | 0; H[5] = (H[5] as number) + f | 0;
  H[6] = (H[6] as number) + g | 0; H[7] = (H[7] as number) + h | 0;
}

/**
 * Hash the 64-byte message `src[li*8..li*8+8] || src[ri*8..ri*8+8]` (node
 * indices into a word array, 8 words per node) into `dst[di*8..]`. `dst` may
 * alias `src`; both inputs are read before the output is written.
 */
export function hashPairWords(src: Int32Array, li: number, ri: number, dst: Int32Array, di: number): void {
  const lo = li * 8, ro = ri * 8;
  for (let i = 0; i < 8; i++) {
    W[i] = src[lo + i] as number;
    W[8 + i] = src[ro + i] as number;
  }
  H.set(IV);
  compress();
  // Second block: constant padding for a 512-bit message.
  W[0] = 0x80000000 | 0;
  for (let i = 1; i < 15; i++) W[i] = 0;
  W[15] = 512;
  compress();
  dst.set(H, di * 8);
}

const LEAF_DOMAIN = new TextEncoder().encode("zkpof-solvent-leaf-v2"); // 21 bytes
const leafBlock = new Uint8Array(64);
leafBlock.set(LEAF_DOMAIN, 0);
leafBlock[45] = 0x80;
// 45 bytes = 360 bits, big-endian in the last 8 bytes.
leafBlock[62] = 360 >> 8;
leafBlock[63] = 360 & 0xff;

/** Leaf hash of `(address, streak)` into `dst[di*8..]`. `entry` points at the 24-byte record (address then streak). */
export function hashLeafInto(bytes: Uint8Array, entryOffset: number, dst: Int32Array, di: number): void {
  // address (20) then streak (4), copied verbatim after the 21-byte domain tag.
  for (let i = 0; i < 24; i++) leafBlock[21 + i] = bytes[entryOffset + i] as number;
  for (let i = 0; i < 16; i++) {
    const o = i * 4;
    W[i] = ((leafBlock[o] as number) << 24) | ((leafBlock[o + 1] as number) << 16) | ((leafBlock[o + 2] as number) << 8) | (leafBlock[o + 3] as number);
  }
  H.set(IV);
  compress();
  dst.set(H, di * 8);
}
