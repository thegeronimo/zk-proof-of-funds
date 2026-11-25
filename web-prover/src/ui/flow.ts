// The interface's state machine. Pure: no I/O, no clock, no React. The App
// component feeds it events (results of network calls, wallet prompts, timer
// ticks) and renders whatever phase it is in.
//
// Safety properties this file enforces (and flow.test.ts checks):
//  - The wallet can only be asked to connect once the published root has been
//    confirmed equal to the request's root, unrevoked, on the right chain,
//    read from an oracle this build trusts, AND the downloaded list has been
//    verified and agrees with the published member count (`canConnect`).
//  - The root is never read from an oracle that is not on the build's allowlist
//    (`shouldReadRoot`); an empty allowlist fails closed.
//  - "hard-stop", "expired", "invalid", "stopped" and "sent" are terminal: no
//    event leaves them.
//  - Anything derived from the wallet (address, signature, membership) is wiped
//    when the flow ends, and the signature is dropped as soon as a proof exists.

import { findSource, isAllowedOracle, type AllowedOracle } from "./config";
import type {
  Hex,
  ListStatus,
  Membership,
  ProofBundle,
  ProofRequest,
  ProveStage,
  PublishedRoot,
} from "../core/types";

/** Below this many qualifying wallets the customer is warned before signing. */
export const MIN_ANONYMITY = 100;

/**
 * How long proving takes on this device, in words ("about 40 seconds"). There
 * is no measurement yet, so the interface just says "Keep this tab open."
 * Fill this in (or derive it from a benchmark) once one exists.
 */
export const PROVE_TIME_ESTIMATE: string | null = null;

export type Phase =
  | "invalid"
  | "expired"
  | "hard-stop"
  | "review"
  | "connect"
  | "lookup"
  | "not-eligible"
  | "small-group"
  | "sign"
  | "proving"
  | "done"
  | "sent"
  | "stopped";

const TERMINAL: readonly Phase[] = ["invalid", "expired", "hard-stop", "stopped", "sent"];
/** Phases in which a late root/list result may still end the flow in a hard stop. */
const CHECKABLE: readonly Phase[] = [
  "review",
  "connect",
  "lookup",
  "not-eligible",
  "small-group",
  "sign",
];

export function isTerminal(phase: Phase): boolean {
  return TERMINAL.includes(phase);
}

export type RootCheck =
  | { status: "checking" }
  | { status: "confirmed"; published: PublishedRoot }
  /**
   * `network`: retryable. `no-rpc` / `no-source`: this build has no RPC endpoint / no trusted
   * oracle configured; fail closed, nothing to retry. `not-published`: the oracle has no root for
   * this request's period; not a connection problem, so no retry.
   */
  | { status: "failed"; reason: RootFailReason; message: string };

export type RootFailReason = "network" | "no-rpc" | "no-source" | "not-published";

export const NO_SOURCE_MESSAGE = "This prover is not configured with a trusted list source.";
export const NOT_PUBLISHED_MESSAGE = "No list is published for this request's period.";

export type ListCheck =
  | { status: "loading" }
  | { status: "ready"; list: ListStatus }
  | { status: "failed"; message: string };

export type HardStopCause =
  | "root-mismatch"
  | "revoked"
  | "chain-mismatch"
  | "list-mismatch"
  | "unknown-oracle";

export interface HardStop {
  cause: HardStopCause;
  /** What Ethereum says, when it was read. */
  published?: PublishedRoot;
  /** Root the downloaded list actually hashed to, when that is the cause. */
  listRoot?: Hex;
  /** Set when the downloaded list and the published entry disagree on the number of wallets. */
  counts?: { published: number; downloaded: number };
  message?: string;
}

export type StageState = "pending" | "active" | "done";
export type StageMap = Record<ProveStage, StageState>;

export interface State {
  phase: Phase;
  /** Unix seconds, advanced by TICK. */
  now: number;
  request: ProofRequest | null;
  snapshotUrl: string;
  /** Only ever an http(s) URL. */
  returnUrl: string | null;
  /** Optional human threshold such as "10 ETH". The request itself carries none. */
  label: string | null;
  invalidMessage: string | null;

  /** Oracles this build trusts (from VITE_ALLOWED_ORACLES). Empty fails closed. */
  allowedOracles: AllowedOracle[];
  rootCheck: RootCheck;
  rootAttempt: number;
  listCheck: ListCheck;
  listAttempt: number;
  hardStop: HardStop | null;

  address: Hex | null;
  /** True once any wallet was connected in this session. Never reset, so copy can be truthful. */
  walletConnected: boolean;
  connectError: string | null;
  membership: Membership | null;
  signing: boolean;
  signError: string | null;
  signature: Hex | null;

  stages: StageMap;
  proveAttempt: number;
  proveError: string | null;
  bundle: ProofBundle | null;
}

export interface LinkInput {
  request: ProofRequest;
  snapshotUrl: string;
  returnUrl?: string;
  label?: string;
  /** Defaults to empty, which fails closed. */
  allowedOracles?: AllowedOracle[];
}

const freshStages = (): StageMap => ({
  locate: "pending",
  witness: "pending",
  prove: "pending",
  check: "pending",
});

/** Build the starting state. `input` is either a parsed link or a parse failure. */
export function initialState(input: LinkInput | { error: string }, now: number): State {
  const base: State = {
    phase: "invalid",
    now,
    request: null,
    snapshotUrl: "",
    returnUrl: null,
    label: null,
    invalidMessage: null,
    allowedOracles: [],
    rootCheck: { status: "checking" },
    rootAttempt: 0,
    listCheck: { status: "loading" },
    listAttempt: 0,
    hardStop: null,
    address: null,
    walletConnected: false,
    connectError: null,
    membership: null,
    signing: false,
    signError: null,
    signature: null,
    stages: freshStages(),
    proveAttempt: 0,
    proveError: null,
    bundle: null,
  };
  if ("error" in input) return { ...base, invalidMessage: input.error };
  const next: State = {
    ...base,
    request: input.request,
    snapshotUrl: input.snapshotUrl,
    returnUrl: input.returnUrl ? safeReturnUrl(input.returnUrl) : null,
    label: input.label ?? null,
    allowedOracles: input.allowedOracles ?? [],
    phase: "review",
  };
  if (now >= input.request.expiry) return { ...next, phase: "expired" };
  if (next.allowedOracles.length === 0) {
    return { ...next, rootCheck: { status: "failed", reason: "no-source", message: NO_SOURCE_MESSAGE } };
  }
  if (!oracleAllowed(next)) return { ...next, phase: "hard-stop", hardStop: { cause: "unknown-oracle" } };
  return next;
}

export type Event =
  | { type: "TICK"; now: number }
  | { type: "ROOT_OK"; published: PublishedRoot }
  | { type: "ROOT_FAILED"; reason: Exclude<RootFailReason, "no-source">; message: string }
  | { type: "ROOT_RETRY" }
  | { type: "LIST_OK"; list: ListStatus }
  | { type: "LIST_FAILED"; kind: "mismatch" | "network"; message: string }
  | { type: "LIST_RETRY" }
  | { type: "GO_CONNECT" }
  | { type: "BACK_TO_REVIEW" }
  | { type: "WALLET_CONNECTED"; address: Hex }
  | { type: "WALLET_FAILED"; message: string }
  | { type: "LOOKUP_RESULT"; membership: Membership }
  | { type: "LOOKUP_FAILED"; message: string }
  | { type: "TRY_ANOTHER" }
  | { type: "SMALL_STOP" }
  | { type: "SMALL_CONTINUE" }
  | { type: "SIGN_START" }
  | { type: "SIGN_REJECTED"; message: string }
  | { type: "SIGNED"; signature: Hex }
  | { type: "PROVE_STAGE"; stage: ProveStage; state: "start" | "done" }
  | { type: "PROVE_DONE"; bundle: ProofBundle }
  | { type: "PROVE_FAILED"; message: string }
  | { type: "PROVE_RETRY" }
  | { type: "PROVE_NOT_ELIGIBLE" }
  | { type: "SENT" };

/** Everything derived from the wallet or the proof, dropped when the flow ends. */
const wipe = {
  address: null,
  membership: null,
  signature: null,
  signing: false,
  bundle: null,
} as const;

const sameHex = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();

function oracleAllowed(s: State): boolean {
  return !!s.request && isAllowedOracle(s.allowedOracles, s.request.chainId, s.request.oracle);
}

/** Both results known and disagreeing on how many wallets the list holds. */
function countMismatch(s: State): HardStop | null {
  if (s.rootCheck.status !== "confirmed" || s.listCheck.status !== "ready") return null;
  const published = s.rootCheck.published.memberCount;
  const downloaded = s.listCheck.list.entries;
  return published === downloaded ? null : { cause: "list-mismatch", published: s.rootCheck.published, counts: { published, downloaded } };
}

function hardStop(s: State, stop: HardStop): State {
  return { ...s, ...wipe, phase: "hard-stop", hardStop: stop };
}

export function reducer(s: State, e: Event): State {
  if (e.type === "TICK") {
    const next = { ...s, now: e.now };
    if (s.request && !isTerminal(s.phase) && e.now >= s.request.expiry) {
      return { ...next, ...wipe, phase: "expired" };
    }
    return next;
  }
  // Terminal phases are final.
  if (isTerminal(s.phase) || !s.request) return s;
  const request = s.request;

  switch (e.type) {
    case "ROOT_OK": {
      if (!CHECKABLE.includes(s.phase)) return s;
      if (!oracleAllowed(s)) return hardStop(s, { cause: "unknown-oracle" });
      const p = e.published;
      if (p.chainId !== request.chainId) return hardStop(s, { cause: "chain-mismatch", published: p });
      if (p.revoked) return hardStop(s, { cause: "revoked", published: p });
      if (!sameHex(p.root, request.solventSetRoot)) {
        return hardStop(s, { cause: "root-mismatch", published: p });
      }
      const next: State = { ...s, rootCheck: { status: "confirmed", published: p } };
      const bad = countMismatch(next);
      return bad ? hardStop(s, bad) : next;
    }
    case "ROOT_FAILED":
      if (s.rootCheck.status !== "checking") return s;
      return { ...s, rootCheck: { status: "failed", reason: e.reason, message: e.message } };
    case "ROOT_RETRY":
      if (s.rootCheck.status !== "failed" || s.rootCheck.reason !== "network") return s;
      if (!oracleAllowed(s)) return s;
      return { ...s, rootCheck: { status: "checking" }, rootAttempt: s.rootAttempt + 1 };

    case "LIST_OK":
      if (!CHECKABLE.includes(s.phase)) return s;
      if (!sameHex(e.list.root, request.solventSetRoot)) {
        return hardStop(s, { cause: "list-mismatch", listRoot: e.list.root });
      }
      {
        const next: State = { ...s, listCheck: { status: "ready", list: e.list } };
        const bad = countMismatch(next);
        return bad ? hardStop(s, bad) : next;
      }
    case "LIST_FAILED":
      if (!CHECKABLE.includes(s.phase)) return s;
      if (e.kind === "mismatch") return hardStop(s, { cause: "list-mismatch", message: e.message });
      if (s.listCheck.status === "ready") return s;
      return { ...s, listCheck: { status: "failed", message: e.message } };
    case "LIST_RETRY":
      if (s.listCheck.status !== "failed") return s;
      return { ...s, listCheck: { status: "loading" }, listAttempt: s.listAttempt + 1 };

    case "GO_CONNECT":
      if (!canConnect(s)) return s;
      return { ...s, phase: "connect", connectError: null };
    case "BACK_TO_REVIEW":
      if (s.phase !== "connect") return s;
      return { ...s, phase: "review", connectError: null };

    case "WALLET_CONNECTED":
      if (s.phase !== "connect") return s;
      return { ...s, phase: "lookup", address: e.address, walletConnected: true, membership: null, connectError: null };
    case "WALLET_FAILED":
      if (s.phase !== "connect") return s;
      return { ...s, connectError: e.message };

    case "LOOKUP_RESULT": {
      if (s.phase !== "lookup" || s.listCheck.status !== "ready") return s;
      if (!e.membership.qualifies) return { ...s, phase: "not-eligible", membership: e.membership };
      const next = { ...s, membership: e.membership, signError: null, signing: false };
      return s.listCheck.list.eligible < MIN_ANONYMITY
        ? { ...next, phase: "small-group" }
        : { ...next, phase: "sign" };
    }
    case "LOOKUP_FAILED":
      if (s.phase !== "lookup") return s;
      return { ...s, ...wipe, phase: "connect", connectError: e.message };

    case "TRY_ANOTHER":
      if (s.phase !== "not-eligible" && s.phase !== "sign" && s.phase !== "lookup") return s;
      return { ...s, ...wipe, phase: "connect", connectError: null, signError: null };

    case "SMALL_STOP":
      if (s.phase !== "small-group") return s;
      return { ...s, ...wipe, phase: "stopped" };
    case "SMALL_CONTINUE":
      if (s.phase !== "small-group") return s;
      return { ...s, phase: "sign", signError: null };

    case "SIGN_START":
      if (s.phase !== "sign" || s.signing) return s;
      return { ...s, signing: true, signError: null };
    case "SIGN_REJECTED":
      if (s.phase !== "sign" || !s.signing) return s;
      return { ...s, signing: false, signError: e.message };
    case "SIGNED":
      if (s.phase !== "sign" || !s.signing) return s;
      return {
        ...s,
        phase: "proving",
        signing: false,
        signature: e.signature,
        stages: freshStages(),
        proveError: null,
        proveAttempt: s.proveAttempt + 1,
      };

    case "PROVE_STAGE":
      if (s.phase !== "proving") return s;
      return { ...s, stages: { ...s.stages, [e.stage]: e.state === "start" ? "active" : "done" } };
    case "PROVE_DONE":
      if (s.phase !== "proving") return s;
      return {
        ...s,
        phase: "done",
        bundle: e.bundle,
        signature: null,
        stages: { locate: "done", witness: "done", prove: "done", check: "done" },
      };
    case "PROVE_FAILED":
      if (s.phase !== "proving") return s;
      return { ...s, proveError: e.message };
    case "PROVE_RETRY":
      if (s.phase !== "proving" || !s.proveError) return s;
      return { ...s, proveError: null, stages: freshStages(), proveAttempt: s.proveAttempt + 1 };
    case "PROVE_NOT_ELIGIBLE":
      if (s.phase !== "proving") return s;
      return { ...s, ...wipe, phase: "not-eligible" };

    case "SENT":
      if (s.phase !== "done") return s;
      return { ...s, ...wipe, phase: "sent" };
  }
}

// ---------------------------------------------------------------- selectors

/**
 * The single rule for whether the wallet prompt may open. Used by the reducer's
 * GO_CONNECT and by the Review screen's button, so they cannot disagree: the
 * published root passed AND the downloaded list is verified and agrees with it.
 */
export function canConnect(s: State): boolean {
  return s.phase === "review" && s.rootCheck.status === "confirmed" && s.listCheck.status === "ready";
}

/** True when the request's source is a publisher-signed log this build trusts, not a contract. */
export function sourceIsSigned(s: State): boolean {
  return !!s.request && !!findSource(s.allowedOracles, s.request.chainId, s.request.oracle)?.logUrl;
}

/** How to name the place the list is checked against. */
export function sourceWords(s: State): { signed: boolean; on: string; name: string; term: string } {
  return sourceIsSigned(s)
    ? { signed: true, on: "in the publisher's signed log", name: "the publisher's signed log", term: "In the publisher's log" }
    : { signed: false, on: "on Ethereum", name: "Ethereum", term: "Published on Ethereum" };
}

/** Why Connect is disabled, or null when it is enabled. */
export function connectBlockReason(s: State): string | null {
  if (canConnect(s)) return null;
  const where = sourceWords(s).name;
  const rc = s.rootCheck;
  if (rc.status === "failed") {
    switch (rc.reason) {
      case "no-source":
        return `${NO_SOURCE_MESSAGE} Connecting is turned off.`;
      case "no-rpc":
        return `Connecting is turned off because this page could not check the list against ${where}.`;
      case "not-published":
        return "Connecting is turned off because no list is published for this request's period.";
      default:
        return `Connecting is turned off until the list has been checked against ${where}.`;
    }
  }
  if (rc.status === "checking") return `Connecting is available once the list has been checked against ${where}.`;
  if (s.listCheck.status === "failed") return "Connecting is turned off until the list has been downloaded and checked.";
  return "Getting the published list…";
}

/** Whether the effect that reads the published root should run now. Never for an unrecognised oracle. */
export function shouldReadRoot(s: State): boolean {
  return !!s.request && !isTerminal(s.phase) && s.rootCheck.status === "checking" && oracleAllowed(s);
}

/** Whether the list should be downloaded now. Skipped when there is no trusted source at all. */
export function shouldLoadList(s: State): boolean {
  if (!s.request || isTerminal(s.phase)) return false;
  return !(s.rootCheck.status === "failed" && s.rootCheck.reason === "no-source");
}

/** Second line under "Published list": what the published entry actually claims. */
export function provenanceLine(p: 0 | 1 | 2, signed = false): string {
  if (signed) return "Signed by the publisher: balances are not proven, and this page cannot tell whether others are shown the same log";
  switch (p) {
    case 2:
      return "Completeness and balances proven for the recorded block range";
    case 1:
      return "Balances proven; completeness not proven";
    default:
      return "Operator-asserted: not independently proven";
  }
}

/** "the last check" / "each of the last 3 checks"; use after "at". */
export function streakPhrase(minStreak: number): string {
  return minStreak <= 1 ? "the last check" : `each of the last ${minStreak} checks`;
}

/** "5,200 wallets meet this request" (rounded when large). */
export function walletsMeet(n: number): string {
  return n === 1 ? "1 wallet meets this request" : `${approxWallets(n)} meet this request`;
}

/** Hard-stop footer: truthful about whether a wallet was ever connected. */
/** What to tell the customer when the wallet did not produce a usable signature. Nothing was sent in any case. */
export function signFailureMessage(kind: "declined" | "network" | "unusable" | "other", chainId?: number): string {
  switch (kind) {
    case "declined":
      return "You rejected the request in your wallet. Nothing was signed or sent. You can try again.";
    case "network":
      return `Your wallet is set to a different network from this request${chainId ? ` (chain ${chainId})` : ""} and could not switch to it. Select or add that network in your wallet, then try again. Nothing was sent.`;
    case "unusable":
      return "This wallet cannot be used here. The proof needs a signature made by the wallet's own key, and this one did not give that. Smart-contract wallets (such as Safe) and smart accounts work this way. Nothing was sent. Use an ordinary wallet account that holds the funds.";
    default:
      return "Your wallet did not sign the message. Nothing was sent. You can try again.";
  }
}

export function walletStatement(walletConnected: boolean, bank: string): string {
  return walletConnected
    ? `Nothing was sent to ${bank}, and your wallet has been disconnected from this page.`
    : `Your wallet was never connected and nothing was sent to ${bank}.`;
}

export type RowState = "done" | "active" | "pending";

/** The four rows on the Prove screen, derived from real stage events. */
export function proveRows(stages: StageMap): { rows: RowState[]; percent: number } {
  const build: RowState =
    stages.witness === "done" && stages.prove === "done"
      ? "done"
      : stages.witness !== "pending" || stages.prove !== "pending"
        ? "active"
        : "pending";
  const rows: RowState[] = ["done", stages.locate, build, stages.check];
  // Between stage events nothing is "active"; show the next row as the one in progress.
  const firstOpen = rows.findIndex((r) => r !== "done");
  if (firstOpen >= 0 && rows[firstOpen] === "pending") rows[firstOpen] = "active";
  const done = rows.filter((r) => r === "done").length;
  const hasActive = rows.includes("active");
  const percent = done === 4 ? 100 : Math.round(((done + (hasActive ? 0.5 : 0)) / 4) * 100);
  return { rows, percent };
}

/** Wizard step for the top bar: 1 Review .. 4 Prove, 5 = everything finished. */
export function stepOf(phase: Phase): number {
  switch (phase) {
    case "connect":
    case "lookup":
    case "not-eligible":
      return 2;
    case "small-group":
    case "sign":
    case "stopped":
      return 3;
    case "proving":
      return 4;
    case "done":
    case "sent":
      return 5;
    default:
      return 1;
  }
}

// ------------------------------------------------------------------ helpers

/** `0x71C4…9A3e` */
export function shortHex(h: string): string {
  return h.length > 14 ? `${h.slice(0, 6)}…${h.slice(-4)}` : h;
}

/** `card-tier:gold` becomes `Gold card tier`; anything else is shown as given. */
export function humanAction(action: string): string {
  const m = /^([a-z0-9]+(?:-[a-z0-9]+)*):([a-z0-9]+(?:-[a-z0-9]+)*)$/i.exec(action);
  if (!m) return action;
  const words = (x: string) => x.replace(/-/g, " ");
  const right = words(m[2]);
  return `${right.charAt(0).toUpperCase()}${right.slice(1)} ${words(m[1])}`;
}

/** "at least 10 ETH", or the neutral phrase when the request carries no threshold. */
export function atLeast(label: string | null): string {
  return label ? `at least ${label}` : "at least the published threshold";
}

export function formatCountdown(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const sec = s % 60;
  if (h > 0) return `${h} h ${m} min`;
  if (m > 0) return `${m} min ${sec} s`;
  return `${sec} s`;
}

/** "about 300,000 wallets" (two significant digits above 100), exact when small. */
export function approxWallets(n: number): string {
  if (n < 100) return `${n.toLocaleString("en-US")} wallet${n === 1 ? "" : "s"}`;
  const digits = Math.floor(Math.log10(n)) - 1;
  const unit = 10 ** digits;
  return `about ${(Math.round(n / unit) * unit).toLocaleString("en-US")} wallets`;
}

export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${Math.round(n / 1024)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

export function bundleBytes(bundle: ProofBundle): number {
  return new TextEncoder().encode(JSON.stringify(bundle)).length;
}

export function proofFileName(bundle: ProofBundle): string {
  return `proof-${bundle.challenge.replace(/^0x/i, "").slice(0, 8)}.json`;
}

/** Parse as an absolute http(s) URL; anything else (javascript:, data:, relative) yields null. */
export function safeReturnUrl(raw: string): string | null {
  try {
    const u = new URL(raw);
    return u.protocol === "https:" || u.protocol === "http:" ? u.href : null;
  } catch {
    return null;
  }
}

function base64url(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/**
 * `returnUrl#proof=<base64url(JSON bundle)>`. The proof travels in the
 * fragment, which browsers never send to a server. Null if the URL is not
 * http(s). Any fragment already on the URL is replaced.
 */
export function buildSendUrl(returnUrl: string, bundle: ProofBundle): string | null {
  const safe = safeReturnUrl(returnUrl);
  if (!safe) return null;
  const u = new URL(safe);
  u.hash = `proof=${base64url(JSON.stringify(bundle))}`;
  return u.href;
}

/** Host to show next to the Send button, or null if the URL is unusable. */
export function sendHost(returnUrl: string): string | null {
  const safe = safeReturnUrl(returnUrl);
  return safe ? new URL(safe).host : null;
}
