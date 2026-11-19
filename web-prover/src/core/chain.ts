// Read the published solvent-set root from SolventSetOracle over plain
// JSON-RPC. Mirrors crates/modea-prover/src/chain.rs. The calls name the
// policy and a set index, never an address.
import { keccak256, toBytes } from "viem";
import { fromHex, toHex } from "./bytes";
import type { Hex, ProofRequest, PublishedRoot } from "./types";

/** How far back from the latest entry to look for the requested epoch. */
const MAX_LOOKBACK = 64;

/** The oracle has no root for the request's policy and epoch (or no set at all for the policy). Not a connection problem. */
export class RootNotPublishedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "RootNotPublishedError";
  }
}

function selector(signature: string): Uint8Array {
  return fromHex(keccak256(toBytes(signature))).subarray(0, 4);
}

async function rpc(url: string, method: string, params: unknown[]): Promise<string> {
  let res: Response;
  try {
    res = await fetch(url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      credentials: "omit",
      referrerPolicy: "no-referrer",
    });
  } catch (e) {
    throw new Error(`RPC request failed: ${(e as Error).message}`);
  }
  if (!res.ok) throw new Error(`RPC request failed: HTTP ${res.status}`);
  let body: { result?: unknown; error?: unknown };
  try {
    body = (await res.json()) as typeof body;
  } catch {
    throw new Error("RPC returned invalid JSON");
  }
  if (body.error !== undefined) throw new Error(`RPC error from ${method}: ${JSON.stringify(body.error)}`);
  if (typeof body.result !== "string") throw new Error(`RPC ${method} returned no result`);
  return body.result;
}

async function ethCall(url: string, to: Hex, data: Uint8Array): Promise<Uint8Array> {
  const result = await rpc(url, "eth_call", [{ to, data: toHex(data) }, "finalized"]);
  try {
    return fromHex(result);
  } catch {
    throw new Error("eth_call returned non-hex data");
  }
}

function wordU64(word: Uint8Array): number {
  for (let i = 0; i < 24; i++) if (word[i] !== 0) throw new Error("ABI value does not fit in 64 bits");
  const v = new DataView(word.buffer, word.byteOffset, 32).getBigUint64(24, false);
  if (v > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error("ABI value exceeds the safe integer range");
  return Number(v);
}

function word(v: number): Uint8Array {
  const w = new Uint8Array(32);
  new DataView(w.buffer).setBigUint64(24, BigInt(v), false);
  return w;
}

function concatBytes(...p: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(p.reduce((n, x) => n + x.length, 0));
  let o = 0;
  for (const x of p) {
    out.set(x, o);
    o += x.length;
  }
  return out;
}

/** Decode the 13-word `SetEntry` returned by `getSetEntry`. */
export function decodeSetEntry(chainId: number, data: Uint8Array): PublishedRoot {
  if (data.length !== 13 * 32) throw new Error(`unexpected getSetEntry response length ${data.length}`);
  const w = (i: number) => data.subarray(i * 32, (i + 1) * 32);
  const provenance = wordU64(w(9));
  if (provenance > 2) throw new Error(`unknown provenance value ${provenance}`);
  const revoked = wordU64(w(12));
  if (revoked > 1) throw new Error("malformed revoked flag");
  const memberCount = wordU64(w(8));
  if (memberCount > 0xffffffff) throw new Error("memberCount out of range");
  return {
    chainId,
    root: toHex(w(0)),
    epoch: wordU64(w(4)),
    memberCount,
    provenance: provenance as 0 | 1 | 2,
    revoked: revoked === 1,
  };
}

export async function readPublishedRootImpl(rpcUrl: string, request: ProofRequest): Promise<PublishedRoot> {
  const chainHex = await rpc(rpcUrl, "eth_chainId", []);
  if (!/^0x[0-9a-fA-F]+$/.test(chainHex)) throw new Error("eth_chainId returned a non-numeric value");
  const chainId = Number(BigInt(chainHex));

  const policy = fromHex(request.policyId);
  const latestRaw = await ethCall(rpcUrl, request.oracle, concatBytes(selector("latestSetIndex(bytes32)"), policy)).catch((e) => {
    const msg = (e as Error).message;
    // A revert from the oracle means "nothing there"; anything else (HTTP, network, bad JSON) is a connection problem.
    if (msg.startsWith("RPC error from")) throw new RootNotPublishedError(`no set has been published for this policy (${msg})`);
    throw new Error(`no set could be read for this policy (${msg})`);
  });
  if (latestRaw.length !== 32) throw new Error("unexpected latestSetIndex response");
  const latest = wordU64(latestRaw);

  for (let back = 0; back <= Math.min(latest, MAX_LOOKBACK); back++) {
    const index = latest - back;
    const data = await ethCall(
      rpcUrl,
      request.oracle,
      concatBytes(selector("getSetEntry(bytes32,uint256)"), policy, word(index)),
    );
    const entry = decodeSetEntry(chainId, data);
    if (entry.epoch === request.epoch) return entry;
    if (entry.epoch < request.epoch) break;
  }
  throw new RootNotPublishedError(`no root is published on-chain for epoch ${request.epoch} of this policy`);
}
