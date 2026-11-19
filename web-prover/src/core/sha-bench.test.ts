// Measures the own word-based SHA-256 tree against @noble/hashes (a transitive
// dependency of viem, importable here without touching package.json) and
// WebCrypto, on the generated fixtures. Skipped where a fixture is missing.
import { sha256 } from "@noble/hashes/sha2";
import { existsSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { Snapshot, HEADER_LEN, ENTRY_LEN } from "./snapshot";
import { fixturePath, loadFixture } from "./testutil";

const LEAF = new TextEncoder().encode("zkpof-solvent-leaf-v2");

/** Same tree, byte-oriented, using noble. */
function nobleRoot(bytes: Uint8Array): string {
  const n = (bytes.length - HEADER_LEN) / ENTRY_LEN;
  let level = new Uint8Array(n * 32);
  const msg = new Uint8Array(45);
  msg.set(LEAF, 0);
  for (let i = 0; i < n; i++) {
    msg.set(bytes.subarray(HEADER_LEN + i * ENTRY_LEN, HEADER_LEN + (i + 1) * ENTRY_LEN), 21);
    level.set(sha256(msg), i * 32);
  }
  let len = n;
  while (len > 1) {
    const pairs = (len + 1) >>> 1;
    for (let i = 0; i < pairs; i++) {
      const l = level.subarray(64 * i, 64 * i + 32);
      const r = 2 * i + 1 < len ? level.subarray(64 * i + 32, 64 * i + 64) : l;
      const two = new Uint8Array(64);
      two.set(l, 0);
      two.set(r, 32);
      level.set(sha256(two), 32 * i);
    }
    len = pairs;
  }
  return Buffer.from(level.subarray(0, 32)).toString("hex");
}

for (const name of ["300k", "1300k"]) {
  const have = existsSync(fixturePath(name, "snapshot.bin"));
  describe.skipIf(!have)(`sha256 tree on the ${name} fixture`, () => {
    it("own tree == noble tree == expected root; timings", () => {
      const { snapshot, expected, request } = loadFixture(name);
      const snap = Snapshot.parse(snapshot);
      const t0 = performance.now();
      const own = snap.rootAndPath(expected.address, request.minStreak);
      const tOwn = performance.now() - t0;
      expect(own.root).toBe(expected.root);
      expect(own.member?.leafIndex).toBe(expected.leafIndex);
      expect(own.member?.siblings.length).toBe(expected.depth);
      expect(own.eligible).toBe(expected.eligible);
      const t1 = performance.now();
      const nb = nobleRoot(snapshot);
      const tNoble = performance.now() - t1;
      expect(`0x${nb}`).toBe(expected.root);
      console.log(`[sha ${name}] own words-based: ${tOwn.toFixed(0)} ms; noble sha256: ${tNoble.toFixed(0)} ms`);
    });
  });
}

describe("WebCrypto per-call cost", () => {
  it("measures crypto.subtle.digest on 64-byte inputs", async () => {
    const n = 100_000;
    const buf = new Uint8Array(64).fill(7);
    const t0 = performance.now();
    for (let i = 0; i < n; i++) await crypto.subtle.digest("SHA-256", buf);
    const dt = performance.now() - t0;
    const own = sha256(buf); // keep noble honest in this block too
    expect(own.length).toBe(32);
    console.log(`[sha webcrypto] ${n} sequential digests: ${dt.toFixed(0)} ms -> ${((dt / n) * 2_600_000 / 1000).toFixed(1)} s extrapolated for 2.6M`);
  });
});
