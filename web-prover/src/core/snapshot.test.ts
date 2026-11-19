import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { fromHex, toHex } from "./bytes";
import { hashLeafInto, hashPairWords } from "./sha256";
import { ENTRY_LEN, HEADER_LEN, Snapshot } from "./snapshot";
import { loadFixture } from "./testutil";
import type { Hex } from "./types";

const { request, snapshot: bytes, expected } = loadFixture();
const snap = Snapshot.parse(bytes);

describe("sha256 specialisations", () => {
  it("node hash equals node:crypto", () => {
    const l = createHash("sha256").update("a").digest();
    const r = createHash("sha256").update("b").digest();
    const buf = new Int32Array(24);
    for (let k = 0; k < 2; k++) for (let i = 0; i < 8; i++) buf[k * 8 + i] = ([l, r][k] as Buffer).readInt32BE(4 * i);
    hashPairWords(buf, 0, 1, buf, 2);
    const out = Buffer.alloc(32);
    for (let i = 0; i < 8; i++) out.writeInt32BE(buf[16 + i] as number, 4 * i);
    expect(out.toString("hex")).toBe(createHash("sha256").update(Buffer.concat([l, r])).digest("hex"));
  });
  it("leaf hash equals node:crypto", () => {
    const rec = new Uint8Array(24);
    rec.set(fromHex("0x6c0eecdcf29cfa4baabea101c85c8a1a96d9adbb"), 0);
    new DataView(rec.buffer).setUint32(20, 5, false);
    const out = new Int32Array(8);
    hashLeafInto(rec, 0, out, 0);
    const hex = Buffer.alloc(32);
    for (let i = 0; i < 8; i++) hex.writeInt32BE(out[i] as number, 4 * i);
    expect(hex.toString("hex")).toBe(
      createHash("sha256").update(Buffer.concat([Buffer.from("zkpof-solvent-leaf-v2"), Buffer.from(rec)])).digest("hex"),
    );
  });
});

describe("snapshot vs the Rust reference", () => {
  it("parses the header", () => {
    expect(snap.length).toBe(expected.entries);
    expect(snap.claimedRoot).toBe(expected.root);
    expect(snap.epoch).toBe(request.epoch);
    expect(snap.policyId).toBe(request.policyId);
  });
  it("root, leafIndex, streak, siblings, eligible equal expected.*", () => {
    const r = snap.rootAndPath(expected.address, request.minStreak);
    expect(r.root).toBe(expected.root);
    expect(r.eligible).toBe(expected.eligible);
    expect(r.member?.leafIndex).toBe(expected.leafIndex);
    expect(r.member?.streak).toBe(expected.streak);
    expect(r.member?.siblings.map(toHex)).toEqual(expected.siblings);
    expect(r.member?.siblings.length).toBe(expected.depth);
  });
  it("a non-member gets the right root and no path", () => {
    const r = snap.rootAndPath(("0x" + "ee".repeat(20)) as Hex, request.minStreak);
    expect(r.root).toBe(expected.root);
    expect(r.member).toBeUndefined();
    expect(r.eligible).toBe(expected.eligible);
  });
  it("root without an address", () => {
    expect(snap.rootAndPath(undefined, 0).eligible).toBe(expected.entries);
    expect(snap.rootAndPath(undefined, 0).root).toBe(expected.root);
  });
  it("indexOf finds every entry and rejects absent ones", () => {
    for (let i = 0; i < snap.length; i++) expect(snap.indexOf(snap.entry(i).address)).toBe(i);
    expect(snap.indexOf(new Uint8Array(20))).toBeUndefined();
    expect(snap.indexOf(new Uint8Array(20).fill(255))).toBeUndefined();
  });
  it("every member's path folds to the root (odd-level duplication included)", () => {
    for (const i of [0, 1, 150, 298, 299]) {
      const a = snap.entry(i).address;
      const r = snap.rootAndPath(a, 0);
      expect(r.root).toBe(expected.root);
      expect(r.member?.leafIndex).toBe(i);
    }
  });
  it("flipping one streak byte changes the root", () => {
    const b = Uint8Array.from(bytes);
    b[HEADER_LEN + 100 * ENTRY_LEN + 23] ^= 1;
    const r = Snapshot.parse(b).rootAndPath(undefined, 0);
    expect(r.root).not.toBe(expected.root);
  });
  it("flipping an address byte (staying sorted) changes the root", () => {
    const b = Uint8Array.from(bytes);
    b[HEADER_LEN + 100 * ENTRY_LEN + 19] ^= 1;
    // may or may not stay sorted; if it parses, the root must differ
    try {
      expect(Snapshot.parse(b).rootAndPath(undefined, 0).root).not.toBe(expected.root);
    } catch {
      /* became unsorted: also rejected */
    }
  });
  it("a lying header root is exposed by recomputation", () => {
    const b = Uint8Array.from(bytes);
    b[48] ^= 1;
    const s = Snapshot.parse(b);
    expect(s.claimedRoot).not.toBe(expected.root);
    expect(s.rootAndPath(undefined, 0).root).toBe(expected.root);
  });
  it("edge sizes: 1, 2, 3 entries agree with node:crypto", () => {
    for (const n of [1, 2, 3, 5]) {
      const b = new Uint8Array(HEADER_LEN + n * ENTRY_LEN);
      b.set(new TextEncoder().encode("ZKPOFSS2"), 0);
      new DataView(b.buffer).setUint32(80, n, false);
      for (let i = 0; i < n; i++) {
        b[HEADER_LEN + i * ENTRY_LEN + 19] = i + 1;
        b[HEADER_LEN + i * ENTRY_LEN + 23] = i + 1;
      }
      let level: Buffer[] = Array.from({ length: n }, (_, i) =>
        createHash("sha256").update(Buffer.concat([Buffer.from("zkpof-solvent-leaf-v2"), Buffer.from(b.subarray(HEADER_LEN + i * ENTRY_LEN, HEADER_LEN + (i + 1) * ENTRY_LEN))])).digest(),
      );
      while (level.length > 1) {
        const next: Buffer[] = [];
        for (let i = 0; i < level.length; i += 2) next.push(createHash("sha256").update(Buffer.concat([level[i] as Buffer, (level[i + 1] ?? level[i]) as Buffer])).digest());
        level = next;
      }
      expect(Snapshot.parse(b).rootAndPath(undefined, 0).root).toBe(`0x${(level[0] as Buffer).toString("hex")}`);
    }
  });
  it("empty set uses the sentinel root", () => {
    const b = new Uint8Array(HEADER_LEN);
    b.set(new TextEncoder().encode("ZKPOFSS2"), 0);
    const r = Snapshot.parse(b).rootAndPath(undefined, 0);
    expect(r.root).toBe("0x" + createHash("sha256").update("zkpof-empty-solvent-set-v1").digest("hex"));
  });
});

describe("malformed snapshots are rejected", () => {
  it("truncated header", () => expect(() => Snapshot.parse(bytes.subarray(0, 50))).toThrow(/header/));
  it("truncated entries", () => expect(() => Snapshot.parse(bytes.subarray(0, bytes.length - 1))).toThrow(/entries/));
  it("trailing byte", () => {
    const b = new Uint8Array(bytes.length + 1);
    b.set(bytes);
    expect(() => Snapshot.parse(b)).toThrow(/entries/);
  });
  it("bad magic", () => {
    const b = Uint8Array.from(bytes);
    b[0] ^= 1;
    expect(() => Snapshot.parse(b)).toThrow(/magic/);
  });
  it("unsorted", () => {
    const b = Uint8Array.from(bytes);
    const a = HEADER_LEN;
    const c = HEADER_LEN + ENTRY_LEN;
    const first = b.slice(a, c);
    b.copyWithin(a, c, c + ENTRY_LEN);
    b.set(first, c);
    expect(() => Snapshot.parse(b)).toThrow(/ascending/);
  });
  it("duplicate", () => {
    const b = Uint8Array.from(bytes);
    b.copyWithin(HEADER_LEN + ENTRY_LEN, HEADER_LEN, HEADER_LEN + ENTRY_LEN);
    expect(() => Snapshot.parse(b)).toThrow(/ascending/);
  });
  it("declared count larger than the body", () => {
    const b = Uint8Array.from(bytes);
    new DataView(b.buffer).setUint32(80, expected.entries + 1, false);
    expect(() => Snapshot.parse(b)).toThrow(/entries/);
  });
});
