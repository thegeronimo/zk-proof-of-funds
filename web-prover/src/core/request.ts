// Request encoding: EIP-712 typed data, digest, public inputs, prover links.
// Mirrors crates/modea-core/src/mode_a.rs.
import { hashTypedData } from "viem";
import { base64urlDecode, base64urlEncode, fromHex, isHexOfLength, toHex } from "./bytes";
import type { Hex, ProofRequest } from "./types";

export const REQUEST_SCHEMA_VERSION = 1;
export const EIP712_NAME = "ZK Proof of Funds";
export const EIP712_VERSION = "1";
export const NOTICE =
  "Signing proves you control a wallet in the published set. It does not move funds or approve any transaction.";

const TYPES = {
  EIP712Domain: [
    { name: "name", type: "string" },
    { name: "version", type: "string" },
    { name: "chainId", type: "uint256" },
    { name: "verifyingContract", type: "address" },
  ],
  ProofRequest: [
    { name: "schemaVersion", type: "uint32" },
    { name: "relyingParty", type: "string" },
    { name: "account", type: "bytes32" },
    { name: "action", type: "string" },
    { name: "policyId", type: "bytes32" },
    { name: "epoch", type: "uint64" },
    { name: "solventSetRoot", type: "bytes32" },
    { name: "minStreak", type: "uint32" },
    { name: "challenge", type: "bytes32" },
    { name: "expiry", type: "uint64" },
    { name: "notice", type: "string" },
  ],
} as const;

/** `eth_signTypedData_v4` payload. 64-bit values are decimal strings (JS wallets lose precision above 2^53), as in Rust. */
export function typedDataFor(r: ProofRequest): unknown {
  return {
    types: {
      EIP712Domain: TYPES.EIP712Domain.map((f) => ({ ...f })),
      ProofRequest: TYPES.ProofRequest.map((f) => ({ ...f })),
    },
    primaryType: "ProofRequest",
    domain: {
      name: EIP712_NAME,
      version: EIP712_VERSION,
      chainId: String(r.chainId),
      verifyingContract: r.oracle,
    },
    message: {
      schemaVersion: r.schemaVersion,
      relyingParty: r.relyingParty,
      account: r.account,
      action: r.action,
      policyId: r.policyId,
      epoch: String(r.epoch),
      solventSetRoot: r.solventSetRoot,
      minStreak: r.minStreak,
      challenge: r.challenge,
      expiry: String(r.expiry),
      notice: NOTICE,
    },
  };
}

/**
 * The same typed data in the shape viem's `signTypedData` / `hashTypedData`
 * accept (bigint for 64-bit and 256-bit integers). For development signing
 * and tests; wallets get `typedDataFor`.
 */
export function viemTypedDataFor(r: ProofRequest) {
  return {
    domain: {
      name: EIP712_NAME,
      version: EIP712_VERSION,
      chainId: BigInt(r.chainId),
      verifyingContract: r.oracle,
    },
    types: { ProofRequest: TYPES.ProofRequest },
    primaryType: "ProofRequest" as const,
    message: {
      schemaVersion: r.schemaVersion,
      relyingParty: r.relyingParty,
      account: r.account,
      action: r.action,
      policyId: r.policyId,
      epoch: BigInt(r.epoch),
      solventSetRoot: r.solventSetRoot,
      minStreak: r.minStreak,
      challenge: r.challenge,
      expiry: BigInt(r.expiry),
      notice: NOTICE,
    },
  };
}

/** EIP-712 digest: keccak256(0x1901 || domainSeparator || structHash). */
export function digestOf(r: ProofRequest): Hex {
  return hashTypedData(viemTypedDataFor(r)) as Hex;
}

/**
 * The 160 bytes a proof for this request must carry: five 32-byte big-endian
 * field elements `digest_hi, digest_lo, root_hi, root_lo, min_streak`, where a
 * 32-byte value splits into two 128-bit limbs (hi = bytes 0..16).
 */
export function publicInputsBytes(r: ProofRequest): Uint8Array {
  const digest = fromHex(digestOf(r));
  const root = fromHex(r.solventSetRoot);
  const out = new Uint8Array(160);
  out.set(digest.subarray(0, 16), 16);
  out.set(digest.subarray(16), 48);
  out.set(root.subarray(0, 16), 80);
  out.set(root.subarray(16), 112);
  new DataView(out.buffer).setUint32(156, r.minStreak, false);
  return out;
}

export function publicInputsOf(r: ProofRequest): Hex {
  return toHex(publicInputsBytes(r));
}

// ── validation ──────────────────────────────────────────────────────────────

const REQUEST_KEYS = [
  "schemaVersion", "chainId", "oracle", "relyingParty", "account", "action",
  "policyId", "epoch", "solventSetRoot", "minStreak", "challenge", "expiry",
] as const;

function uint(v: unknown, name: string, max: number): number {
  if (typeof v !== "number" || !Number.isInteger(v) || v < 0 || v > max) {
    throw new Error(`request field "${name}" must be an integer in 0..${max}`);
  }
  return v;
}

function hexField(v: unknown, name: string, bytes: number): Hex {
  if (!isHexOfLength(v, bytes)) throw new Error(`request field "${name}" must be ${bytes} bytes of 0x-prefixed hex`);
  return v.toLowerCase() as Hex;
}

function str(v: unknown, name: string): string {
  if (typeof v !== "string") throw new Error(`request field "${name}" must be a string`);
  return v;
}

/**
 * Validate an untrusted object as a `ProofRequest`: every field present with
 * the right type, hex fields of the exact byte length (normalised to
 * lowercase), integers within range, no unknown fields, schemaVersion 1.
 * 64-bit values must fit in a JS safe integer.
 */
export function validateRequest(raw: unknown): ProofRequest {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) throw new Error("request must be a JSON object");
  const o = raw as Record<string, unknown>;
  for (const k of Object.keys(o)) {
    if (!(REQUEST_KEYS as readonly string[]).includes(k)) throw new Error(`unknown request field "${k}"`);
  }
  const schemaVersion = uint(o.schemaVersion, "schemaVersion", 0xffffffff);
  if (schemaVersion !== REQUEST_SCHEMA_VERSION) throw new Error(`unsupported request schemaVersion ${schemaVersion}`);
  return {
    schemaVersion,
    chainId: uint(o.chainId, "chainId", Number.MAX_SAFE_INTEGER),
    oracle: hexField(o.oracle, "oracle", 20),
    relyingParty: str(o.relyingParty, "relyingParty"),
    account: hexField(o.account, "account", 32),
    action: str(o.action, "action"),
    policyId: hexField(o.policyId, "policyId", 32),
    epoch: uint(o.epoch, "epoch", Number.MAX_SAFE_INTEGER),
    solventSetRoot: hexField(o.solventSetRoot, "solventSetRoot", 32),
    minStreak: uint(o.minStreak, "minStreak", 0xffffffff),
    challenge: hexField(o.challenge, "challenge", 32),
    expiry: uint(o.expiry, "expiry", Number.MAX_SAFE_INTEGER),
  };
}

// ── prover links ────────────────────────────────────────────────────────────

export interface ProverLinkShape {
  request: ProofRequest;
  snapshotUrl: string;
  returnUrl?: string;
}

function checkUrl(v: string, name: string, allowRootRelative: boolean): string {
  if (allowRootRelative && v.startsWith("/") && !v.startsWith("//") && !v.includes("\\")) return v;
  let u: URL;
  try {
    u = new URL(v);
  } catch {
    throw new Error(`prover link "${name}" is not a valid URL`);
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") throw new Error(`prover link "${name}" must be an http(s) URL`);
  return v;
}

export function parseProverLinkImpl(hash: string): ProverLinkShape {
  const frag = hash.startsWith("#") ? hash.slice(1) : hash;
  if (frag.length === 0) throw new Error("the link has no request in it");
  const params = new URLSearchParams(frag);
  const one = (k: string): string | null => {
    const all = params.getAll(k);
    if (all.length > 1) throw new Error(`prover link has "${k}" more than once`);
    return all[0] ?? null;
  };
  const r = one("r");
  if (r === null) throw new Error('the link is missing its request ("r")');
  const list = one("list");
  if (list === null || list === "") throw new Error('the link is missing the list URL ("list")');
  let json: unknown;
  try {
    json = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(base64urlDecode(r)));
  } catch {
    throw new Error("the request in the link is not valid base64url JSON");
  }
  const request = validateRequest(json);
  const ret = one("return");
  const link: ProverLinkShape = { request, snapshotUrl: checkUrl(list, "list", true) };
  if (ret !== null && ret !== "") link.returnUrl = checkUrl(ret, "return", false);
  return link;
}

export function buildProverLinkImpl(link: ProverLinkShape): string {
  const request = validateRequest(link.request);
  const json = new TextEncoder().encode(JSON.stringify(request, REQUEST_KEYS as unknown as string[]));
  let s = `#r=${base64urlEncode(json)}&list=${encodeURIComponent(checkUrl(link.snapshotUrl, "list", true))}`;
  if (link.returnUrl) s += `&return=${encodeURIComponent(checkUrl(link.returnUrl, "return", false))}`;
  return s;
}

