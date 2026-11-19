import { keccak256, toBytes } from "viem";
import { afterEach, describe, expect, it, vi } from "vitest";
import { fromHex, toHex } from "./bytes";
import { decodeSetEntry } from "./chain";
import { RootNotPublishedError, readPublishedRoot } from "./index";
import { loadFixture } from "./testutil";

const { request } = loadFixture();

function word(v: number | bigint): Uint8Array {
  const w = new Uint8Array(32);
  new DataView(w.buffer).setBigUint64(24, BigInt(v), false);
  return w;
}
function entry(root: Uint8Array, epoch: number, provenance = 2, revoked = 0): Uint8Array {
  const out = new Uint8Array(13 * 32);
  out.set(root, 0);
  out.set(word(epoch), 4 * 32);
  out.set(word(1234), 8 * 32);
  out.set(word(provenance), 9 * 32);
  out.set(word(revoked), 12 * 32);
  return out;
}
const sel = (s: string) => keccak256(toBytes(s)).slice(2, 10);

function mockRpc(entries: Record<number, Uint8Array>, latest: number) {
  const calls: { method: string; params: any[] }[] = [];
  vi.stubGlobal("fetch", async (_url: string, init: { body: string }) => {
    const { method, params } = JSON.parse(init.body);
    calls.push({ method, params });
    let result: string;
    if (method === "eth_chainId") result = "0x7a69";
    else {
      expect(params[1]).toBe("finalized");
      const data: string = params[0].data;
      if (data.startsWith(`0x${sel("latestSetIndex(bytes32)")}`)) result = toHex(word(latest));
      else if (data.startsWith(`0x${sel("getSetEntry(bytes32,uint256)")}`)) {
        const idx = Number(BigInt(`0x${data.slice(-64)}`));
        result = toHex(entries[idx] as Uint8Array);
        expect(data.slice(10, 74)).toBe(request.policyId.slice(2));
      } else throw new Error("unexpected call");
    }
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result }));
  });
  return calls;
}

afterEach(() => vi.unstubAllGlobals());

describe("readPublishedRoot", () => {
  it("finds the entry for the epoch, walking back from the latest", async () => {
    const root = fromHex(request.solventSetRoot);
    mockRpc({ 0: entry(new Uint8Array(32).fill(1), request.epoch - 1), 1: entry(root, request.epoch), 2: entry(new Uint8Array(32).fill(3), request.epoch + 1) }, 2);
    const r = await readPublishedRoot("http://rpc.test", { ...request, epoch: request.epoch });
    expect(r).toEqual({ chainId: 31337, root: request.solventSetRoot, epoch: request.epoch, memberCount: 1234, provenance: 2, revoked: false });
  });
  it("only ever sends the three known JSON-RPC calls, each addressed to the request's oracle with selector + policyId (+ index)", async () => {
    const calls = mockRpc({ 0: entry(fromHex(request.solventSetRoot), request.epoch) }, 0);
    await readPublishedRoot("http://rpc.test", request);
    expect(calls.map((c) => c.method)).toEqual(["eth_chainId", "eth_call", "eth_call"]);
    expect(calls[0]?.params).toEqual([]);
    const latest = calls[1]!.params[0];
    const entryCall = calls[2]!.params[0];
    for (const [call, bytes, selSig] of [
      [latest, 36, "latestSetIndex(bytes32)"],
      [entryCall, 68, "getSetEntry(bytes32,uint256)"],
    ] as const) {
      expect(Object.keys(call).sort()).toEqual(["data", "to"]); // no from, no value, nothing else
      expect(call.to.toLowerCase()).toBe(request.oracle.toLowerCase());
      expect(call.data).toMatch(/^0x[0-9a-f]+$/);
      expect((call.data.length - 2) / 2).toBe(bytes);
      expect(call.data.slice(2, 10)).toBe(sel(selSig));
      expect(call.data.slice(10, 74)).toBe(request.policyId.slice(2));
    }
    expect(entryCall.data.slice(74)).toBe("0".repeat(64)); // set index 0, nothing else
    for (const c of calls.slice(1)) expect(c.params[1]).toBe("finalized");
  });
  it("rejects when no entry exists for the epoch", async () => {
    mockRpc({ 0: entry(new Uint8Array(32), request.epoch - 1) }, 0);
    await expect(readPublishedRoot("http://rpc.test", request)).rejects.toThrow(/no root is published/);
    await expect(readPublishedRoot("http://rpc.test", request)).rejects.toMatchObject({ name: "RootNotPublishedError" });
    await expect(readPublishedRoot("http://rpc.test", request)).rejects.toBeInstanceOf(RootNotPublishedError);
  });
  it("a revert on latestSetIndex means nothing is published; an HTTP failure is a plain error", async () => {
    vi.stubGlobal("fetch", async (_u: string, init: { body: string }) => {
      const { method } = JSON.parse(init.body);
      return new Response(JSON.stringify(method === "eth_chainId" ? { result: "0x1" } : { error: { code: 3, message: "execution reverted" } }));
    });
    await expect(readPublishedRoot("http://rpc.test", request)).rejects.toMatchObject({ name: "RootNotPublishedError" });
    vi.stubGlobal("fetch", async (_u: string, init: { body: string }) =>
      JSON.parse(init.body).method === "eth_chainId" ? new Response(JSON.stringify({ result: "0x1" })) : new Response("x", { status: 502 }),
    );
    const e = await readPublishedRoot("http://rpc.test", request).catch((x) => x);
    expect(e).toBeInstanceOf(Error);
    expect(e.name).not.toBe("RootNotPublishedError");
  });
  it("surfaces RPC errors", async () => {
    vi.stubGlobal("fetch", async () => new Response(JSON.stringify({ error: { code: -32000, message: "execution reverted" } })));
    await expect(readPublishedRoot("http://rpc.test", request)).rejects.toThrow(/RPC error/);
  });
});

describe("decodeSetEntry", () => {
  it("rejects malformed entries", () => {
    const good = entry(new Uint8Array(32), 1);
    expect(() => decodeSetEntry(1, good.subarray(0, good.length - 32))).toThrow();
    expect(() => decodeSetEntry(1, entry(new Uint8Array(32), 1, 3))).toThrow(/provenance/);
    expect(() => decodeSetEntry(1, entry(new Uint8Array(32), 1, 0, 2))).toThrow(/revoked/);
    const big = Uint8Array.from(good);
    big[4 * 32] = 1; // epoch beyond 64 bits
    expect(() => decodeSetEntry(1, big)).toThrow();
    expect(decodeSetEntry(1, entry(new Uint8Array(32), 1, 0, 1)).revoked).toBe(true);
  });
});
