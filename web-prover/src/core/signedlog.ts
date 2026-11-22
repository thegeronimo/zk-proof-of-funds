// A publisher-signed list log, checked in the browser. Mirrors
// crates/modea-core/src/signed_log.rs: same entries, same EIP-712 digests,
// same rules. The two are tested against one committed vector
// (crates/modea-core/testdata/signed-log-vector.json).
//
// This replaces the read of SolventSetOracle when the request's source
// address is a publisher's key instead of a contract. What it proves: the
// list was signed by that key, in an unbroken log, and has not been
// withdrawn in the log this page was served. What it does NOT prove: that
// other readers are served the same log, or that anyone on the list holds
// anything. A signed list is the publisher's word.
import { encodeAbiParameters, hashTypedData, keccak256, recoverAddress, toBytes } from "viem";
import { RootNotPublishedError } from "./chain";
import { isHexOfLength } from "./bytes";
import type { Hex, ProofRequest, PublishedRoot } from "./types";

export const LOG_EIP712_NAME = "ZK Proof of Funds List Log";
export const LOG_EIP712_VERSION = "1";

const ZERO32 = ("0x" + "00".repeat(32)) as Hex;

const HEAD = [
  { name: "seq", type: "uint64" },
  { name: "prev", type: "bytes32" },
  { name: "signedAt", type: "uint64" },
  { name: "policyId", type: "bytes32" },
] as const;

const TYPES = {
  PolicyEntry: [
    ...HEAD,
    { name: "thresholdWei", type: "uint256" },
    { name: "tokenAddress", type: "address" },
    { name: "chainId", type: "uint64" },
    { name: "epochLengthBlocks", type: "uint64" },
    { name: "maxBlockAge", type: "uint64" },
    { name: "rootTTLBlocks", type: "uint64" },
    { name: "scope", type: "string" },
    { name: "trustedMode", type: "bool" },
    { name: "startBlock", type: "uint64" },
    { name: "version", type: "uint32" },
  ],
  ListEntry: [
    ...HEAD,
    { name: "epoch", type: "uint64" },
    { name: "root", type: "bytes32" },
    { name: "policyConfigHash", type: "bytes32" },
    { name: "memberCount", type: "uint32" },
    { name: "blockNumber", type: "uint64" },
    { name: "validUntil", type: "uint64" },
  ],
  WithdrawEntry: [...HEAD, { name: "epoch", type: "uint64" }, { name: "root", type: "bytes32" }],
} as const;

export interface PolicyDoc {
  /** Decimal string; up to 128 bits. */
  thresholdWei: string;
  tokenAddress: Hex;
  chainId: number;
  epochLengthBlocks: number;
  maxBlockAge: number;
  rootTTLBlocks: number;
  scope: string;
  trustedMode: boolean;
  startBlock: number;
  version: number;
}

interface Common {
  seq: number;
  prev: Hex;
  signedAt: number;
  policyId: Hex;
  signature: Hex;
}
export type PolicyEntry = Common & { kind: "policy"; policy: PolicyDoc };
export type ListEntry = Common & {
  kind: "list";
  epoch: number;
  root: Hex;
  policyConfigHash: Hex;
  memberCount: number;
  blockNumber: number;
  /** Unix seconds. */
  validUntil: number;
};
export type WithdrawEntry = Common & { kind: "withdraw"; epoch: number; root: Hex };
export type Entry = PolicyEntry | ListEntry | WithdrawEntry;

export interface ListState {
  root: Hex;
  policyConfigHash: Hex;
  memberCount: number;
  blockNumber: number;
  validUntil: number;
  withdrawn: boolean;
}

export interface LogState {
  policies: Map<Hex, PolicyDoc>;
  /** Keyed by `${policyId}:${epoch}`. */
  lists: Map<string, ListState>;
  len: number;
  head: Hex;
  digests: Hex[];
}

// ── parsing ─────────────────────────────────────────────────────────────────

const MAX_U128 = (1n << 128n) - 1n;

function fail(line: number, what: string): never {
  throw new Error(`list log line ${line}: ${what}`);
}

function keys(o: Record<string, unknown>, allowed: readonly string[], line: number): void {
  for (const k of Object.keys(o)) if (!allowed.includes(k)) fail(line, `unknown field "${k}"`);
  for (const k of allowed) if (!(k in o)) fail(line, `missing field "${k}"`);
}

function uint(v: unknown, name: string, line: number, max = Number.MAX_SAFE_INTEGER): number {
  if (typeof v !== "number" || !Number.isInteger(v) || v < 0 || v > max) fail(line, `"${name}" must be an integer in 0..${max}`);
  return v;
}

function hex(v: unknown, name: string, bytes: number, line: number): Hex {
  if (!isHexOfLength(v, bytes)) fail(line, `"${name}" must be ${bytes} bytes of 0x-prefixed hex`);
  return v.toLowerCase() as Hex;
}

const COMMON = ["kind", "seq", "prev", "signedAt", "policyId", "signature"] as const;
const POLICY_KEYS = [
  "thresholdWei", "tokenAddress", "chainId", "epochLengthBlocks", "maxBlockAge",
  "rootTTLBlocks", "scope", "trustedMode", "startBlock", "version",
] as const;

function parseEntry(raw: unknown, line: number): Entry {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) fail(line, "not a JSON object");
  const o = raw as Record<string, unknown>;
  const common = (): Common => ({
    seq: uint(o.seq, "seq", line),
    prev: hex(o.prev, "prev", 32, line),
    signedAt: uint(o.signedAt, "signedAt", line),
    policyId: hex(o.policyId, "policyId", 32, line),
    signature: hex(o.signature, "signature", 65, line),
  });
  switch (o.kind) {
    case "policy": {
      keys(o, [...COMMON, "policy"], line);
      const p = o.policy;
      if (typeof p !== "object" || p === null || Array.isArray(p)) fail(line, '"policy" must be an object');
      const q = p as Record<string, unknown>;
      keys(q, POLICY_KEYS, line);
      if (typeof q.thresholdWei !== "string" || !/^(0|[1-9][0-9]*)$/.test(q.thresholdWei) || BigInt(q.thresholdWei) > MAX_U128) {
        fail(line, '"thresholdWei" must be a decimal string up to 128 bits');
      }
      if (typeof q.scope !== "string") fail(line, '"scope" must be a string');
      if (typeof q.trustedMode !== "boolean") fail(line, '"trustedMode" must be true or false');
      return {
        kind: "policy",
        ...common(),
        policy: {
          thresholdWei: q.thresholdWei,
          tokenAddress: hex(q.tokenAddress, "tokenAddress", 20, line),
          chainId: uint(q.chainId, "chainId", line),
          epochLengthBlocks: uint(q.epochLengthBlocks, "epochLengthBlocks", line),
          maxBlockAge: uint(q.maxBlockAge, "maxBlockAge", line),
          rootTTLBlocks: uint(q.rootTTLBlocks, "rootTTLBlocks", line),
          scope: q.scope,
          trustedMode: q.trustedMode,
          startBlock: uint(q.startBlock, "startBlock", line),
          version: uint(q.version, "version", line, 0xffffffff),
        },
      };
    }
    case "list":
      keys(o, [...COMMON, "epoch", "root", "policyConfigHash", "memberCount", "blockNumber", "validUntil"], line);
      return {
        kind: "list",
        ...common(),
        epoch: uint(o.epoch, "epoch", line),
        root: hex(o.root, "root", 32, line),
        policyConfigHash: hex(o.policyConfigHash, "policyConfigHash", 32, line),
        memberCount: uint(o.memberCount, "memberCount", line, 0xffffffff),
        blockNumber: uint(o.blockNumber, "blockNumber", line),
        validUntil: uint(o.validUntil, "validUntil", line),
      };
    case "withdraw":
      keys(o, [...COMMON, "epoch", "root"], line);
      return { kind: "withdraw", ...common(), epoch: uint(o.epoch, "epoch", line), root: hex(o.root, "root", 32, line) };
    default:
      return fail(line, "unknown kind");
  }
}

/** One JSON entry per non-empty line. Strict: unknown or missing fields are errors. */
export function parseLog(text: string): Entry[] {
  const out: Entry[] = [];
  text.split("\n").forEach((l, i) => {
    if (l.trim() === "") return;
    let raw: unknown;
    try {
      raw = JSON.parse(l);
    } catch {
      fail(i + 1, "not valid JSON");
    }
    out.push(parseEntry(raw, i + 1));
  });
  return out;
}

// ── digests ─────────────────────────────────────────────────────────────────

/** `PolicyRegistry.configHashOf`, via the ABI encoder (not the EIP-712 path). */
export function configHashOf(p: PolicyDoc): Hex {
  return keccak256(
    encodeAbiParameters(
      [
        { type: "uint256" }, { type: "address" }, { type: "uint64" }, { type: "uint64" }, { type: "uint64" },
        { type: "uint64" }, { type: "bytes32" }, { type: "bool" }, { type: "uint64" }, { type: "uint32" },
      ],
      [
        BigInt(p.thresholdWei), p.tokenAddress, BigInt(p.chainId), BigInt(p.epochLengthBlocks), BigInt(p.maxBlockAge),
        BigInt(p.rootTTLBlocks), keccak256(toBytes(p.scope)), p.trustedMode, BigInt(p.startBlock), p.version,
      ],
    ),
  );
}

/** The EIP-712 digest the publisher signed; also the next entry's `prev`. */
export function entryDigest(e: Entry, chainId: number): Hex {
  const domain = { name: LOG_EIP712_NAME, version: LOG_EIP712_VERSION, chainId: BigInt(chainId) };
  const head = { seq: BigInt(e.seq), prev: e.prev, signedAt: BigInt(e.signedAt), policyId: e.policyId };
  switch (e.kind) {
    case "policy": {
      const p = e.policy;
      return hashTypedData({
        domain,
        types: { PolicyEntry: TYPES.PolicyEntry },
        primaryType: "PolicyEntry",
        message: {
          ...head,
          thresholdWei: BigInt(p.thresholdWei),
          tokenAddress: p.tokenAddress,
          chainId: BigInt(p.chainId),
          epochLengthBlocks: BigInt(p.epochLengthBlocks),
          maxBlockAge: BigInt(p.maxBlockAge),
          rootTTLBlocks: BigInt(p.rootTTLBlocks),
          scope: p.scope,
          trustedMode: p.trustedMode,
          startBlock: BigInt(p.startBlock),
          version: p.version,
        },
      });
    }
    case "list":
      return hashTypedData({
        domain,
        types: { ListEntry: TYPES.ListEntry },
        primaryType: "ListEntry",
        message: {
          ...head,
          epoch: BigInt(e.epoch),
          root: e.root,
          policyConfigHash: e.policyConfigHash,
          memberCount: e.memberCount,
          blockNumber: BigInt(e.blockNumber),
          validUntil: BigInt(e.validUntil),
        },
      });
    case "withdraw":
      return hashTypedData({
        domain,
        types: { WithdrawEntry: TYPES.WithdrawEntry },
        primaryType: "WithdrawEntry",
        message: { ...head, epoch: BigInt(e.epoch), root: e.root },
      });
  }
}

// ── rules ───────────────────────────────────────────────────────────────────

const listKey = (policyId: Hex, epoch: number) => `${policyId}:${epoch}`;

/**
 * Check a whole log and return what it says. Same rules, in the same order,
 * as `verify_log` in Rust; one bad entry makes the whole log unusable.
 */
export async function verifyLog(entries: Entry[], chainId: number, publisher: Hex): Promise<LogState> {
  const st: LogState = { policies: new Map(), lists: new Map(), len: 0, head: ZERO32, digests: [] };
  const latest = new Map<Hex, number>();
  let lastAt = 0;
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i]!;
    const bad = (what: string): never => {
      throw new Error(`list log entry ${i}: ${what}`);
    };
    if (e.seq !== i) bad(`seq is ${e.seq}, expected ${i}`);
    if (e.prev !== st.head) bad("does not follow the entry before it");
    if (e.signedAt < lastAt) bad("signedAt goes backwards");
    lastAt = e.signedAt;
    const digest = entryDigest(e, chainId);
    let signer: string;
    try {
      signer = await recoverAddress({ hash: digest, signature: e.signature });
    } catch {
      return bad("bad signature");
    }
    if (signer.toLowerCase() !== publisher.toLowerCase()) bad("not signed by the publisher");
    if (e.kind === "policy") {
      if (e.policy.chainId !== chainId) bad("policy is for a different chain");
      if (e.policy.epochLengthBlocks === 0) bad("policy has a zero check length");
      if (st.policies.has(e.policyId)) bad("policy is already defined");
      st.policies.set(e.policyId, e.policy);
    } else if (e.kind === "list") {
      const policy = st.policies.get(e.policyId);
      if (!policy) return bad("list for an undefined policy");
      if (e.policyConfigHash !== configHashOf(policy)) bad("list is not under its policy's fingerprint");
      if (e.root === ZERO32) bad("zero root");
      const last = latest.get(e.policyId);
      if (last !== undefined && e.epoch <= last) bad(`epoch ${e.epoch} does not follow epoch ${last}`);
      latest.set(e.policyId, e.epoch);
      st.lists.set(listKey(e.policyId, e.epoch), {
        root: e.root,
        policyConfigHash: e.policyConfigHash,
        memberCount: e.memberCount,
        blockNumber: e.blockNumber,
        validUntil: e.validUntil,
        withdrawn: false,
      });
    } else {
      const list = st.lists.get(listKey(e.policyId, e.epoch));
      if (!list) return bad("withdrawal of a list that was never published");
      if (list.root !== e.root) bad("withdrawal names a different root");
      if (list.withdrawn) bad("list is already withdrawn");
      list.withdrawn = true;
    }
    st.head = digest;
    st.digests.push(digest);
    st.len += 1;
  }
  return st;
}

// ── reading the source ──────────────────────────────────────────────────────

/** Largest log this page will download. */
const MAX_LOG_BYTES = 8 * 1024 * 1024;

/**
 * Fetch the publisher's log from `logUrl` (from this build's configuration,
 * never from the link), check all of it against `publisher`, and return the
 * list for the request's policy and period. The request names only a policy
 * and a period, so the fetch says nothing about the customer.
 *
 * A list past its `validUntil` is reported as not published.
 */
export async function readSignedRootImpl(
  logUrl: string,
  publisher: Hex,
  request: ProofRequest,
  nowSeconds: number = Math.floor(Date.now() / 1000),
): Promise<PublishedRoot> {
  let res: Response;
  try {
    res = await fetch(logUrl, { credentials: "omit", referrerPolicy: "no-referrer", cache: "no-store" });
  } catch (e) {
    throw new Error(`list log request failed: ${(e as Error).message}`);
  }
  if (!res.ok) throw new Error(`list log request failed: HTTP ${res.status}`);
  const text = await res.text();
  if (text.length > MAX_LOG_BYTES) throw new Error("list log is too large");
  const state = await verifyLog(parseLog(text), request.chainId, publisher);
  const list = state.lists.get(listKey(request.policyId.toLowerCase() as Hex, request.epoch));
  if (!list) throw new RootNotPublishedError(`the publisher's log has no list for period ${request.epoch} of this policy`);
  if (nowSeconds > list.validUntil) throw new RootNotPublishedError("the list for this period has expired");
  return {
    chainId: request.chainId,
    root: list.root,
    epoch: request.epoch,
    memberCount: list.memberCount,
    provenance: 0,
    revoked: list.withdrawn,
    source: "signed-log",
  };
}
