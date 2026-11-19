// End to end in Node: real fixture, real signature, real proof (bb.js WASM),
// verified by bb.js AND by the native Barretenberg.
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { BackendType } from "@aztec/bb.js";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { fromHex, toHex } from "./bytes";
import type { ListStore } from "./cache";
import { buildCircuitInputs } from "./inputs";
import { ProvingBackend, ZK_PROOF_BYTES } from "./prover";
import { digestOf, publicInputsBytes } from "./request";
import { recoverSigner } from "./signer";
import { ProverSession } from "./session";
import { Snapshot } from "./snapshot";
import { ListMismatchError, NotEligibleError, type Hex } from "./types";
import { highSTwin, isHighS, loadFixture, loadVk, signWith } from "./testutil";

const BB = join(homedir(), ".bb", "bb");
const VK_NATIVE = resolve(__dirname, "../../../circuits/membership/vk/vk");
const { request, snapshot, devKey, expected } = loadFixture();
const T = 600_000;
// A private CRS cache, so tests never touch (or depend on) the shared ~/.bb-crs.
const CRS = join(tmpdir(), "zkpof-test-crs");

class MemStore implements ListStore {
  m = new Map<string, Uint8Array>();
  async get(k: string) {
    return this.m.get(k);
  }
  async put(k: string, b: Uint8Array) {
    this.m.set(k, b);
  }
  async delete(k: string) {
    this.m.delete(k);
  }
}

function nativeVerify(proof: Uint8Array, publicInputs: Uint8Array): { status: number | null; out: string } {
  const dir = mkdtempSync(join(tmpdir(), "zkpof-e2e-"));
  try {
    writeFileSync(join(dir, "proof"), proof);
    writeFileSync(join(dir, "public_inputs"), publicInputs);
    const r = spawnSync(BB, ["verify", "-s", "ultra_honk", "-k", VK_NATIVE, "-p", join(dir, "proof"), "-i", join(dir, "public_inputs")], {
      encoding: "utf8",
    });
    return { status: r.status, out: `${r.stdout}${r.stderr}`.trim() };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const mk = (store?: ListStore) =>
  new ProverSession({ store, loadVk: async () => loadVk(), bb: { backend: BackendType.Wasm, crsPath: CRS } });

// Every fetch made through the global, recorded as plain lowercase text (url, headers, body as text and hex).
interface NetRecord {
  url: string;
  method: string;
  headers: string;
  body: string;
}
const net: NetRecord[] = [];
const CRS_HOST = "crs.aztec.network";

function recordCall(input: any, init?: any): NetRecord {
  const url = String(input instanceof Request ? input.url : input);
  const hdrs: string[] = [];
  for (const src of [input instanceof Request ? input.headers : undefined, init?.headers]) {
    if (src) for (const [k, v] of new Headers(src).entries()) hdrs.push(`${k}: ${v}`);
  }
  const b = init?.body;
  let body = "";
  if (typeof b === "string") body = b;
  else if (b instanceof URLSearchParams) body = b.toString();
  else if (b instanceof ArrayBuffer || ArrayBuffer.isView(b)) {
    const u8 = b instanceof ArrayBuffer ? new Uint8Array(b) : new Uint8Array(b.buffer, b.byteOffset, b.byteLength);
    body = `${Buffer.from(u8).toString("latin1")} ${Buffer.from(u8).toString("hex")}`;
  } else if (b !== undefined && b !== null) body = "[unreadable body]";
  return { url, method: String(init?.method ?? (input instanceof Request ? input.method : "GET")), headers: hdrs.join("\n"), body };
}

/** Which secrets appear in any recorded URL, header or body (a leak detector; see its negative control). */
function findLeaks(records: NetRecord[], needles: Record<string, string>, leafIndex: number): string[] {
  const found = new Set<string>();
  for (const r of records) {
    const hay = `${r.url}\n${r.headers}\n${r.body}`.toLowerCase();
    for (const [name, hex] of Object.entries(needles)) if (hay.includes(hex.replace(/^0x/, "").toLowerCase())) found.add(name);
    try {
      for (const v of new URL(r.url).searchParams.values()) if (v === String(leafIndex)) found.add("leafIndex");
    } catch {
      /* not a URL: the substring checks above still ran */
    }
  }
  return [...found];
}

let session: ProverSession;
let listFetch: (url: string) => Promise<Response>;
let goodSig: Hex;
let goodBundle: { proof: Hex; publicInputs: Hex };

beforeAll(() => {
  // Only the list URLs are stubbed; everything else (the CRS download) uses the real fetch.
  const realFetch = globalThis.fetch;
  listFetch = async (url) => (url === "http://list.test/snapshot.bin" ? new Response(snapshot as BlobPart) : new Response("nope", { status: 404 }));
  vi.stubGlobal("fetch", (input: any, init?: any) => {
    net.push(recordCall(input, init)); // wraps, never replaces: the routing below is unchanged
    return String(input).startsWith("http://list.test") || String(input).startsWith("http://x/") ? listFetch(String(input)) : realFetch(input, init);
  });
});
afterAll(async () => {
  vi.unstubAllGlobals();
  await session?.dispose();
});

describe("loadList", () => {
  it("downloads, verifies, caches; second call is cached", async () => {
    const store = new MemStore();
    const s = mk(store);
    const a = await s.loadList(request, "http://list.test/snapshot.bin");
    expect(a).toMatchObject({ root: expected.root, entries: expected.entries, eligible: expected.eligible, bytes: snapshot.length, cached: false });
    expect(store.m.size).toBe(1);
    const b = await s.loadList(request, "http://list.test/WRONG-URL-NOT-USED");
    expect(b.cached).toBe(true);
    expect(b.root).toBe(expected.root);
    expect(await s.lookup(expected.address)).toEqual({ found: true, streak: expected.streak, qualifies: true });
    expect((await s.lookup(("0x" + "ee".repeat(20)) as Hex)).found).toBe(false);
    await s.dispose();
  });
  it("wrong policy / epoch / root throw ListMismatchError and cache nothing", async () => {
    for (const r of [
      { ...request, policyId: ("0x" + "11".repeat(32)) as Hex },
      { ...request, epoch: request.epoch + 1 },
      { ...request, solventSetRoot: ("0x" + "22".repeat(32)) as Hex },
    ]) {
      const store = new MemStore();
      await expect(mk(store).loadList(r, "http://list.test/snapshot.bin")).rejects.toBeInstanceOf(ListMismatchError);
      expect(store.m.size).toBe(0);
    }
  });
  it("a tampered streak byte throws ListMismatchError", async () => {
    const bad = Uint8Array.from(snapshot);
    bad[84 + 24 * 10 + 23] ^= 1;
    const saved = listFetch;
    listFetch = async () => new Response(bad as BlobPart);
    try {
      await expect(mk(new MemStore()).loadList(request, "http://x/")).rejects.toBeInstanceOf(ListMismatchError);
    } finally {
      listFetch = saved;
    }
  });
  it("a corrupt cache entry is discarded and the network used", async () => {
    const store = new MemStore();
    const s = mk(store);
    await s.loadList(request, "http://list.test/snapshot.bin");
    const k = [...store.m.keys()][0] as string;
    const bad = Uint8Array.from(snapshot);
    bad[84 + 5] ^= 1;
    store.m.set(k, bad);
    const again = await s.loadList(request, "http://list.test/snapshot.bin");
    expect(again.cached).toBe(false);
    expect(Uint8Array.from(store.m.get(k) as Uint8Array)).toEqual(snapshot);
  });
  it("HTTP errors are plain errors", async () => {
    await expect(mk().loadList(request, "http://list.test/missing")).rejects.toThrow(/HTTP 404/);
  });
});

describe("proving", () => {
  it("signer recovery finds the fixture address and normalises high-s", async () => {
    const sig = await signWith(devKey, request);
    const a = await recoverSigner(digestOf(request), sig);
    expect(toHex(a.address)).toBe(expected.address);
    const twin = highSTwin(sig);
    expect(isHighS(sig) || isHighS(twin)).toBe(true);
    const b = await recoverSigner(digestOf(request), twin);
    expect(toHex(b.address)).toBe(expected.address);
    expect(toHex(b.signature)).toBe(toHex(a.signature));
    // v in {0,1} is accepted too
    const raw = fromHex(sig);
    raw[64] = (raw[64] as number) - 27;
    expect(toHex((await recoverSigner(digestOf(request), toHex(raw))).address)).toBe(expected.address);
    raw[64] = 5;
    await expect(recoverSigner(digestOf(request), toHex(raw))).rejects.toThrow(/recovery byte/);
  });

  it("circuit inputs have the shapes the circuit expects", async () => {
    const sig = await signWith(devKey, request);
    const signer = await recoverSigner(digestOf(request), sig);
    const path = Snapshot.parse(snapshot).rootAndPath(signer.address, request.minStreak).member!;
    const i = buildCircuitInputs(request, signer, path) as Record<string, any>;
    expect(i.siblings.length).toBe(24);
    expect(i.siblings.every((w: number[]) => w.length === 8)).toBe(true);
    expect(i.siblings[expected.depth]).toEqual([0, 0, 0, 0, 0, 0, 0, 0]);
    expect(i.depth).toBe(expected.depth);
    expect(i.leaf_index).toBe(expected.leafIndex);
    expect(i.pk_x.length).toBe(32);
    expect(i.signature.length).toBe(64);
    expect(i.request_digest).toEqual([toHex(fromHex(expected.digest).subarray(0, 16)), toHex(fromHex(expected.digest).subarray(16))]);
  });

  it("proves, verifies in bb.js (vk.bin and derived vk) and natively; tampering fails both", async () => {
    net.length = 0; // record everything from here: loadList + prove
    session = mk(new MemStore());
    await session.loadList(request, "http://list.test/snapshot.bin");
    goodSig = await signWith(devKey, request);
    const stages: string[] = [];
    const { bundle, timings } = await session.prove(request, goodSig, {
      threads: 1,
      onStage: (s, st) => stages.push(`${s}:${st}`),
    });
    console.log("timings (wasm, 1 thread, includes backend init in prove):", JSON.stringify(timings));
    expect(stages).toEqual(["locate:start", "locate:done", "witness:start", "witness:done", "prove:start", "prove:done", "check:start", "check:done"]);
    expect(bundle.statementVersion).toBe(1);
    expect(bundle.challenge).toBe(request.challenge);
    expect(bundle.publicInputs).toBe(expected.publicInputs);
    const proof = fromHex(bundle.proof);
    const pubs = fromHex(bundle.publicInputs);
    expect(proof.length).toBe(ZK_PROOF_BYTES);
    expect(proof.length).toBe(16256);
    goodBundle = bundle;

    // ---- Privacy: nothing about the wallet appeared in any request made while loading the list and proving.
    const signer = await recoverSigner(digestOf(request), goodSig);
    const sigBytes = fromHex(goodSig);
    const needles: Record<string, string> = {
      address: expected.address,
      publicKeyX: toHex(signer.pkX),
      publicKeyY: toHex(signer.pkY),
      signatureR: toHex(sigBytes.subarray(0, 32)),
      signatureS: toHex(sigBytes.subarray(32, 64)),
      signatureFull: goodSig,
      devKey,
      ...Object.fromEntries(expected.siblings.map((h, i) => [`sibling${i}`, h])),
    };
    expect(expected.siblings.length).toBeGreaterThan(0);
    // Negative control: the detector must flag records that do contain a secret.
    expect(findLeaks([{ url: `http://list.test/x?a=${expected.address}`, method: "GET", headers: "", body: "" }], needles, expected.leafIndex)).toContain("address");
    expect(findLeaks([{ url: "http://list.test/x", method: "POST", headers: "", body: JSON.stringify({ s: signer.pkX && toHex(signer.pkX) }) }], needles, expected.leafIndex)).toContain("publicKeyX");
    expect(findLeaks([{ url: "http://list.test/x", method: "GET", headers: `x-a: ${expected.siblings[0]!.toUpperCase()}`, body: "" }], needles, expected.leafIndex)).toContain("sibling0");
    expect(findLeaks([{ url: `http://list.test/x?i=${expected.leafIndex}`, method: "GET", headers: "", body: "" }], needles, expected.leafIndex)).toContain("leafIndex");
    // And the real record: it must exist (the list was fetched) and be clean.
    console.log("recorded fetches:", JSON.stringify(net.map((r) => `${r.method} ${r.url}`)));
    expect(net.some((r) => r.url.split("?")[0] === "http://list.test/snapshot.bin")).toBe(true);
    expect(findLeaks(net, needles, expected.leafIndex)).toEqual([]);
    // Only the list host and the CRS host were contacted.
    expect([...new Set(net.map((r) => new URL(r.url).host))].filter((h) => h !== "list.test" && h !== CRS_HOST)).toEqual([]);
    // The list request carries nothing but the URL: no body, no query.
    for (const r of net.filter((x) => new URL(x.url).host === "list.test")) {
      expect(new URL(r.url).search).toBe("");
      expect(r.body).toBe("");
    }

    // Native Barretenberg 3.0.0-nightly.20251104.
    const ok = nativeVerify(proof, pubs);
    console.log("native verify (good):", `exit=${ok.status}`, ok.out.split("\n").pop());
    expect(ok.status).toBe(0);

    // bb.js against the committed vk.bin and against a key it derives itself.
    const be = await ProvingBackend.create({ vk: loadVk(), threads: 1, bb: { backend: BackendType.Wasm, crsPath: CRS } });
    try {
      expect(await be.verify(proof, pubs)).toBe(true);
      const derived = await be.deriveVk();
      expect(Buffer.from(derived).equals(Buffer.from(loadVk()))).toBe(true);
      expect(await be.verify(proof, pubs, derived)).toBe(true);

      // Tamper: min_streak 3 -> 4 (canonical, so only the proof can catch it), and a digest bit.
      for (const idx of [159, 31]) {
        const bad = Uint8Array.from(pubs);
        bad[idx] ^= 1;
        expect(await be.verify(proof, bad)).toBe(false);
        const n = nativeVerify(proof, bad);
        console.log(`native verify (tampered byte ${idx}):`, `exit=${n.status}`, n.out.split("\n").pop());
        expect(n.status).not.toBe(0);
      }
      // A tampered proof fails both too.
      const badProof = Uint8Array.from(proof);
      badProof[1000] ^= 1;
      expect(await be.verify(badProof, pubs)).toBe(false);
      expect(nativeVerify(badProof, pubs).status).not.toBe(0);
      // Truncated (non-ZK sized) proof is rejected by length.
      expect(await be.verify(proof.subarray(0, 14624), pubs)).toBe(false);
    } finally {
      await be.destroy();
    }
  }, T);

  it("two proofs of the same statement differ (zero knowledge: fresh randomness)", async () => {
    const again = await session.prove(request, goodSig, { threads: 1 });
    expect(again.bundle.proof).not.toBe(goodBundle.proof);
    expect(nativeVerify(fromHex(again.bundle.proof), fromHex(again.bundle.publicInputs)).status).toBe(0);
  }, T);

  it("the high-s twin of a valid signature still proves (normalised)", async () => {
    const twin = highSTwin(goodSig);
    const { bundle } = await session.prove(request, twin, { threads: 1 });
    expect(nativeVerify(fromHex(bundle.proof), fromHex(bundle.publicInputs)).status).toBe(0);
    expect(bundle.publicInputs).toBe(expected.publicInputs);
  }, T);

  it("a wrong signer throws NotEligibleError", async () => {
    const other = ("0x" + "01".repeat(32)) as Hex;
    const sig = await signWith(other, request);
    await expect(session.prove(request, sig, { threads: 1 })).rejects.toBeInstanceOf(NotEligibleError);
  }, T);

  it("a signature over a different request recovers a stranger: NotEligibleError", async () => {
    const sig = await signWith(devKey, { ...request, action: "something-else" });
    await expect(session.prove(request, sig, { threads: 1 })).rejects.toBeInstanceOf(NotEligibleError);
  }, T);

  it("a streak below the minimum throws NotEligibleError", async () => {
    const r = { ...request, minStreak: expected.streak + 1 };
    const s = mk(new MemStore());
    await s.loadList(r, "http://list.test/snapshot.bin");
    expect(await s.lookup(expected.address)).toMatchObject({ found: true, qualifies: false });
    await expect(s.prove(r, await signWith(devKey, r), { threads: 1 })).rejects.toBeInstanceOf(NotEligibleError);
    await s.dispose();
  }, T);

  it("proving against a different request than the loaded list is refused", async () => {
    await expect(session.prove({ ...request, minStreak: 1 }, goodSig, { threads: 1 })).rejects.toThrow(/different request/);
  });

  it("public inputs are exactly publicInputsBytes(request)", () => {
    expect(toHex(publicInputsBytes(request))).toBe(goodBundle.publicInputs);
  });
});
