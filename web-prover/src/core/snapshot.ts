// Binary solvent-set snapshot ("ZKPOFSS2"). Mirrors crates/modea-core/src/snapshot.rs.
//
//   0   8   magic "ZKPOFSS2"
//   8   32  policy_id
//   40  8   epoch, big-endian
//   48  32  root as published on-chain (a CLAIM; recomputed, never trusted)
//   80  4   entry count, big-endian
//   84  24n entries: address(20) || streak(4, BE), strictly ascending by address
import { bytesEqual, toHex } from "./bytes";
import { hashLeafInto, hashPairWords } from "./sha256";
import type { Hex } from "./types";

export const MAGIC = new TextEncoder().encode("ZKPOFSS2");
export const HEADER_LEN = 84;
export const ENTRY_LEN = 24;

/** `SHA256("zkpof-empty-solvent-set-v1")`; the root of an empty set (EMPTY_SET_ROOT in Rust). */
export const EMPTY_SET_ROOT: Hex = "0xd8bf5d04d144b2f516e9e385272948b54f534876047251f87a3aaa171b83784d";

export interface MemberPath {
  leafIndex: number;
  streak: number;
  /** Leaf to root, 32 bytes each. */
  siblings: Uint8Array[];
}

export interface PathResult {
  /** Root recomputed from the entries. */
  root: Hex;
  member?: MemberPath;
  /** Entries with streak >= minStreak: the group a proof hides in. */
  eligible: number;
}

/** Thrown for a structurally invalid snapshot. */
export class SnapshotFormatError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SnapshotFormatError";
  }
}

function addrBytes(a: Hex | Uint8Array): Uint8Array {
  if (typeof a !== "string") {
    if (a.length !== 20) throw new Error("address must be 20 bytes");
    return a;
  }
  if (!/^0x[0-9a-fA-F]{40}$/.test(a)) throw new Error("address must be 20 bytes of hex");
  const out = new Uint8Array(20);
  for (let i = 0; i < 20; i++) out[i] = parseInt(a.slice(2 + 2 * i, 4 + 2 * i), 16);
  return out;
}

export class Snapshot {
  readonly policyId: Hex;
  readonly epoch: number;
  /** The root the file claims. Not trusted until recomputed. */
  readonly claimedRoot: Hex;
  readonly length: number;

  private constructor(private readonly bytes: Uint8Array, policyId: Hex, epoch: number, claimedRoot: Hex, length: number) {
    this.policyId = policyId;
    this.epoch = epoch;
    this.claimedRoot = claimedRoot;
    this.length = length;
  }

  /** Parse and validate structure: magic, exact length, strictly ascending addresses. Keeps a reference to `bytes`. */
  static parse(bytes: Uint8Array): Snapshot {
    if (bytes.length < HEADER_LEN) throw new SnapshotFormatError("snapshot shorter than its header");
    if (!bytesEqual(bytes.subarray(0, 8), MAGIC)) throw new SnapshotFormatError("not a zkpof solvent-set snapshot (bad magic)");
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const epochBig = dv.getBigUint64(40, false);
    if (epochBig > BigInt(Number.MAX_SAFE_INTEGER)) throw new SnapshotFormatError("epoch out of range");
    const count = dv.getUint32(80, false);
    const body = bytes.length - HEADER_LEN;
    if (body !== count * ENTRY_LEN) {
      throw new SnapshotFormatError(`snapshot declares ${count} entries but carries ${body} bytes of them`);
    }
    for (let i = 1; i < count; i++) {
      const o = HEADER_LEN + (i - 1) * ENTRY_LEN;
      const p = o + ENTRY_LEN;
      let cmp = 0;
      for (let j = 0; j < 20; j++) {
        const x = bytes[o + j] as number;
        const y = bytes[p + j] as number;
        if (x !== y) {
          cmp = x < y ? -1 : 1;
          break;
        }
      }
      if (cmp >= 0) throw new SnapshotFormatError(`snapshot entries are not strictly ascending at index ${i}`);
    }
    return new Snapshot(
      bytes,
      toHex(bytes.subarray(8, 40)),
      Number(epochBig),
      toHex(bytes.subarray(48, 80)),
      count,
    );
  }

  /** `[address, streak]` of entry `i`. */
  entry(i: number): { address: Uint8Array; streak: number } {
    const o = HEADER_LEN + i * ENTRY_LEN;
    const dv = new DataView(this.bytes.buffer, this.bytes.byteOffset + o, ENTRY_LEN);
    return { address: this.bytes.subarray(o, o + 20), streak: dv.getUint32(20, false) };
  }

  /** Binary search. Local only: nothing leaves the process. */
  indexOf(address: Hex | Uint8Array): number | undefined {
    const a = addrBytes(address);
    let lo = 0;
    let hi = this.length;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      const o = HEADER_LEN + mid * ENTRY_LEN;
      let cmp = 0;
      for (let j = 0; j < 20; j++) {
        const x = this.bytes[o + j] as number;
        const y = a[j] as number;
        if (x !== y) {
          cmp = x < y ? -1 : 1;
          break;
        }
      }
      if (cmp === 0) return mid;
      if (cmp < 0) lo = mid + 1;
      else hi = mid;
    }
    return undefined;
  }

  /**
   * One pass: hash every leaf, fold the tree once, and collect the sibling at
   * each level for `address` on the way up. Same rules as the Rust tree:
   * SHA-256 pairs, last node duplicated on odd levels. `address` may be
   * omitted to only recompute the root and the eligible count.
   */
  rootAndPath(address: Hex | Uint8Array | undefined, minStreak: number): PathResult {
    const n = this.length;
    const target = address === undefined ? undefined : this.indexOf(address);
    if (n === 0) return { root: EMPTY_SET_ROOT, eligible: 0 };

    const { levels, eligible } = this.tree(minStreak);
    const top = levels[levels.length - 1] as Int32Array;
    const root = toHex(wordsToBytes(top, 0));
    if (target === undefined) return { root, eligible };

    const siblings: Uint8Array[] = [];
    let idx = target;
    for (let l = 0; l < levels.length - 1; l++) {
      const level = levels[l] as Int32Array;
      const len = level.length / 8;
      const sib = idx % 2 === 0 ? idx + 1 : idx - 1;
      // Odd level: the last node is its own sibling.
      siblings.push(wordsToBytes(level, Math.min(sib, len - 1)));
      idx = Math.floor(idx / 2);
    }
    return { root, eligible, member: { leafIndex: target, streak: this.entry(target).streak, siblings } };
  }

  private cachedLevels?: Int32Array[];
  private cachedEligible = new Map<number, number>();

  /**
   * Every level of the tree, leaves first, hashed once and kept. The first
   * call does the one full pass (about 2 hashes per entry); later calls for
   * any address only read siblings out of it. Costs 64 bytes per entry of
   * memory (about 83 MB at 1.3 million entries), held in the worker.
   */
  private tree(minStreak: number): { levels: Int32Array[]; eligible: number } {
    const n = this.length;
    let eligible = this.cachedEligible.get(minStreak);
    if (this.cachedLevels && eligible !== undefined) return { levels: this.cachedLevels, eligible };

    const needLevels = !this.cachedLevels;
    const leaves = needLevels ? new Int32Array(n * 8) : undefined;
    eligible = 0;
    for (let i = 0; i < n; i++) {
      const o = HEADER_LEN + i * ENTRY_LEN;
      const streak = (((this.bytes[o + 20] as number) << 24) | ((this.bytes[o + 21] as number) << 16) | ((this.bytes[o + 22] as number) << 8) | (this.bytes[o + 23] as number)) >>> 0;
      if (streak >= minStreak) eligible++;
      if (leaves) hashLeafInto(this.bytes, o, leaves, i);
    }
    this.cachedEligible.set(minStreak, eligible);

    if (leaves) {
      const levels: Int32Array[] = [leaves];
      let prev = leaves;
      let len = n;
      while (len > 1) {
        const pairs = (len + 1) >>> 1;
        const next = new Int32Array(pairs * 8);
        for (let i = 0; i < pairs; i++) {
          hashPairWords(prev, 2 * i, Math.min(2 * i + 1, len - 1), next, i);
        }
        levels.push(next);
        prev = next;
        len = pairs;
      }
      this.cachedLevels = levels;
    }
    return { levels: this.cachedLevels as Int32Array[], eligible };
  }
}

function wordsToBytes(words: Int32Array, node: number): Uint8Array {
  const out = new Uint8Array(32);
  const dv = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) dv.setInt32(4 * i, words[node * 8 + i] as number, false);
  return out;
}
