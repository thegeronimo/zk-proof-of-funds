/**
 * The bank console's plain logic: the shapes the verifier's staff API
 * returns, and how its codes are put into words. No React, no network.
 */

import { formatUnits } from "viem";
import { findPolicy, formatThreshold } from "../config/policies";
import { blocksAsDuration, chainName, groupDigits } from "../console/policyModel";

export type ProvenanceCode = "operator_asserted" | "balances_proven" | "range_scan_proven";

/**
 * What a list's `validUntil` and the verifier's `headBlock` count in:
 * blocks of the list's chain, or unix seconds when the lists come from a
 * publisher-signed log instead of a contract.
 */
export type ListClock = "block" | "unix";

/** A policy as a publisher-signed log states it (the registry's fields). */
export interface PolicyDoc {
  thresholdWei: string;
  tokenAddress: string;
  chainId: number;
  epochLengthBlocks: number;
  maxBlockAge: number;
  rootTTLBlocks: number;
  scope: string;
  trustedMode: boolean;
  startBlock: number;
  version: number;
}

/** One published list, as the verifier's root source sees it. */
export interface ListRecord {
  policyId: string;
  epoch: number;
  root: string;
  policyConfigHash: string;
  provenance: ProvenanceCode;
  /** A block number on the list's chain. */
  validUntil: number;
  revoked: boolean;
  finalized: boolean;
  /** Only in the policy picker, and only when the list source states the policy. */
  policy?: PolicyDoc | null;
}

export interface Requirement {
  action: string;
  label: string;
  /** `config`: set in the service's configuration file. `staff`: added here. */
  source: "config" | "staff";
  createdAt: number | null;
  policyId: string;
  policyConfigHash: string;
  minStreak: number;
  minProvenance: ProvenanceCode;
  grantTtlSecs: number;
  list: { latest: ListRecord | null; problem: string | null };
  counts: { issued: number; confirmed: number; refused: number; turnedAway: number };
}

/** A customer the verifier refused to issue a request to. No check exists for it. */
export interface TurnedAway {
  accountRef: string;
  action: string;
  /** An outcome code, such as `root_revoked`. */
  reason: string;
  at: number;
}

export type CheckStatus = "confirmed" | "refused" | "waiting" | "expired";

export interface Check {
  challenge: string;
  accountRef: string;
  action: string;
  policyId: string;
  epoch: number;
  minStreak: number;
  issuedAt: number;
  expiresAt: number;
  status: CheckStatus;
  attempts: number;
  lastOutcome: string | null;
  lastAttemptAt: number | null;
  grant: { id: number; grantedAt: number; expiresAt: number; status: "active" | "expired" } | null;
}

export interface CheckDetail {
  check: Check;
  request: { relyingParty: string; chainId: number; oracle: string; solventSetRoot: string };
  attempts: { outcome: string; at: number }[];
  requirement: Omit<Requirement, "label" | "source" | "createdAt" | "list" | "counts"> | null;
  listNow: ListRecord | null;
  headBlock: number;
  now: number;
}

export interface Overview {
  relyingParty: string;
  chainId: number;
  oracle: string;
  requestTtlSecs: number;
  headBlock: number;
  /** Absent from an older verifier: blocks. */
  listClock?: ListClock;
  now: number;
  statement: { version: number; proofSystem: string; bbVersion: string; vkSha256: string };
}

export interface NewRequirement {
  action: string;
  label: string;
  policyId: string;
  policyConfigHash: string;
  minStreak: number;
  minProvenance: ProvenanceCode;
  grantTtlSecs: number;
}

// ── Words ────────────────────────────────────────────────────────────────────

/** How a list is backed, in the order the verifier ranks them. */
export const EVIDENCE: { code: ProvenanceCode; title: string; desc: string; short: string }[] = [
  {
    code: "range_scan_proven",
    title: "Fully proven lists only",
    desc: "The balances are proven, and so is that no qualifying wallet in the scanned range was left off.",
    short: "balances and coverage proven",
  },
  {
    code: "balances_proven",
    title: "Proven balances",
    desc: "Every wallet on the list is proven to hold the amount. Whether anyone was left off is the publisher's word.",
    short: "balances proven",
  },
  {
    code: "operator_asserted",
    title: "Also accept the publisher's word",
    desc: "Accept lists the publisher vouches for without a proof. You are trusting the publisher completely.",
    short: "vouched for by the publisher",
  },
];

export function evidenceShort(code: ProvenanceCode): string {
  return EVIDENCE.find((e) => e.code === code)?.short ?? code;
}

/**
 * What a policy means: from this build's catalog, else from the policy the
 * list source itself states (a signed log does).
 */
export function policyWords(policyId: string, doc?: PolicyDoc | null): string | null {
  const known = findPolicy(policyId);
  if (!known) {
    if (!doc) return null;
    // The native asset is taken to have 18 decimals. A token's decimals are
    // not in the policy, so its amount is given in the token's smallest unit.
    const native = /^0x0{40}$/.test(doc.tokenAddress);
    const amount = native
      ? `${formatUnits(BigInt(doc.thresholdWei), 18)} of the native asset`
      : `${groupDigits(BigInt(doc.thresholdWei))} smallest units of token ${doc.tokenAddress.slice(0, 10)}…`;
    return `Holds at least ${amount} on ${chainName(doc.chainId)}`;
  }
  const asset = known.token_address ? `of token ${known.token_address.slice(0, 10)}…` : "";
  return `Holds at least ${formatThreshold(known)} ${asset}`.trim() + ` on ${chainName(known.chain_id)}`;
}

export function shortHex(value: string, head = 10, tail = 6): string {
  return value.length > head + tail + 1 ? `${value.slice(0, head)}…${value.slice(-tail)}` : value;
}

export function plural(n: number, one: string, many = `${one}s`): string {
  return `${groupDigits(n)} ${n === 1 ? one : many}`;
}

/** A length of time in the largest unit that reads well. */
export function duration(secs: number): string {
  if (secs < 90) return plural(Math.round(secs), "second");
  if (secs < 90 * 60) return plural(Math.round(secs / 60), "minute");
  if (secs < 36 * 3600) return plural(Math.round(secs / 3600), "hour");
  return plural(Math.round(secs / 86400), "day");
}

export function ago(at: number, now: number): string {
  const d = now - at;
  if (d < 5) return "just now";
  return d < 0 ? `in ${duration(-d)}` : `${duration(d)} ago`;
}

export function dateTime(unix: number): string {
  return new Date(unix * 1000).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

/** True when lists come from a publisher-signed log, not a contract. */
export function signedLists(overview: { listClock?: ListClock } | undefined): boolean {
  return overview?.listClock === "unix";
}

/** What the 20-byte source address is. */
export function sourceWord(overview: { listClock?: ListClock } | undefined): string {
  return signedLists(overview) ? "publisher key" : "list contract";
}

/** How long a list still has: in blocks and roughly in time, or in time alone for a signed log. */
export function listLife(list: ListRecord, headBlock: number, chainId: number, clock: ListClock = "block"): string {
  const left = list.validUntil - headBlock;
  if (clock === "unix") return left < 0 ? `expired ${duration(-left)} ago` : `good for another ${duration(left)}`;
  if (left < 0) return `expired ${plural(-left, "block")} ago`;
  const time = blocksAsDuration(BigInt(left), chainId);
  return `good for ${plural(left, "more block")}${time ? ` (${time})` : ""}`;
}

/**
 * Every outcome code the verifier can record, in plain words. `group` is the
 * stage of verification it belongs to (see `STAGES`).
 */
const OUTCOMES: Record<string, { group: number; text: string }> = {
  unknown_challenge: { group: 0, text: "The proof named a request this service never issued." },
  challenge_wrong_account: { group: 0, text: "The proof was sent in by a different account than the one the request was issued to." },
  challenge_used: { group: 0, text: "This request had already been used. A proof counts once." },
  challenge_expired: { group: 0, text: "The request had run out of time before the proof arrived." },
  statement_not_approved: { group: 1, text: "The proof is in a format this service has not approved." },
  wrong_relying_party: { group: 2, text: "The request names a different organisation." },
  action_mismatch: { group: 2, text: "The proof was offered for a different requirement than the request was issued for." },
  unknown_action: { group: 2, text: "The requirement no longer exists." },
  wrong_eligibility_source: { group: 3, text: "The list does not come from the source this service is set to trust." },
  policy_mismatch: { group: 3, text: "The request is for a different policy than the requirement uses." },
  streak_below_tier: { group: 3, text: "The request asks for fewer consecutive checks than the requirement does." },
  root_not_found: { group: 4, text: "No list is published for that policy and check." },
  root_changed: { group: 4, text: "The published list is no longer the one the request was issued against." },
  root_revoked: { group: 4, text: "The list has been withdrawn." },
  root_expired: { group: 4, text: "The list has passed its expiry." },
  root_not_final: { group: 4, text: "The list is too recent to rely on yet." },
  policy_config_mismatch: { group: 4, text: "The list was published under a different rule than the one this requirement pinned." },
  provenance_too_low: { group: 4, text: "The list is not backed strongly enough for this requirement." },
  public_inputs_mismatch: { group: 5, text: "The proof was made for different details than the request." },
  proof_malformed: { group: 5, text: "What arrived is not a proof of the right kind." },
  proof_invalid: { group: 5, text: "The proof does not check out for this request." },
  internal: { group: -1, text: "The service failed while checking. This says nothing about the customer." },
};

export function outcomeWords(code: string | null): string {
  if (!code) return "";
  if (code === "granted") return "Confirmed.";
  return OUTCOMES[code]?.text ?? `Refused (${code}).`;
}

/** Why a requirement cannot be used right now. */
export function listProblemWords(code: string): string {
  return OUTCOMES[code]?.text ?? code;
}

/** The stages of verification, in the order the service runs them. */
export const STAGES: { title: string; desc: string }[] = [
  {
    title: "The request was yours, and still open",
    desc: "It was issued by this service to this account, had not been used, and had not run out of time.",
  },
  {
    title: "The proof format is an approved one",
    desc: "The proof system, statement version and verification key are the ones this service is pinned to.",
  },
  {
    title: "It was for your organisation and this requirement",
    desc: "The request names you and the requirement it was issued for, and that requirement still exists.",
  },
  {
    title: "It points at the right source and policy",
    desc: "The chain, the list source and the policy are the ones the requirement uses, with at least its minimum consecutive checks.",
  },
  {
    title: "The list was still good when the proof arrived",
    desc: "Read again at that moment: published, not withdrawn, not expired, final, unchanged, under the pinned rule and backed strongly enough.",
  },
  {
    title: "The proof checks out",
    desc: "A zero-knowledge proof that some wallet on that list signed this exact request.",
  },
];

export type StageState = "passed" | "failed" | "not-reached" | "unknown";

/**
 * The state of each stage for one submission. A confirmation passed all of
 * them. A refusal failed at one: the ones before it passed, the ones after
 * were not reached.
 */
export function stageStates(outcome: string): StageState[] {
  if (outcome === "granted") return STAGES.map(() => "passed");
  const failedAt = OUTCOMES[outcome]?.group ?? -1;
  if (failedAt < 0) return STAGES.map(() => "unknown");
  return STAGES.map((_, i) => (i < failedAt ? "passed" : i === failedAt ? "failed" : "not-reached"));
}

/** A code for a requirement, suggested from its name. */
export function suggestAction(label: string): string {
  return label
    .toLowerCase()
    .normalize("NFKD")
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 64);
}

export const ACTION_PATTERN = /^[A-Za-z0-9:_.-]{1,64}$/;

export interface RequirementDraft {
  label: string;
  action: string;
  policyId: string;
  minProvenance: ProvenanceCode;
  minStreak: string;
  days: string;
}

export type DraftErrors = Partial<Record<keyof RequirementDraft, string>>;

export function parseRequirement(
  draft: RequirementDraft,
  policies: ListRecord[],
  taken: string[]
): { value: NewRequirement } | { errors: DraftErrors } {
  const errors: DraftErrors = {};
  const label = draft.label.trim();
  const action = draft.action.trim();
  if (!label) errors.label = "Give the requirement a name.";
  else if (label.length > 80) errors.label = "Keep the name to 80 characters.";
  if (!action) errors.action = "Enter a code.";
  else if (!ACTION_PATTERN.test(action)) errors.action = "Use letters, digits and : _ - . only, up to 64 characters.";
  else if (taken.includes(action)) errors.action = "Another requirement already uses this code.";
  const policy = policies.find((p) => p.policyId === draft.policyId);
  if (!policy) errors.policyId = "Choose a policy.";
  const streak = /^\d+$/.test(draft.minStreak.trim()) ? Number(draft.minStreak.trim()) : NaN;
  if (!(streak >= 1 && streak <= 100000)) errors.minStreak = "Enter a whole number, 1 or more.";
  const days = /^\d+$/.test(draft.days.trim()) ? Number(draft.days.trim()) : NaN;
  if (!(days >= 1 && days <= 3650)) errors.days = "Enter a whole number of days, 1 to 3650.";
  if (Object.keys(errors).length > 0 || !policy) return { errors };
  return {
    value: {
      action,
      label,
      policyId: policy.policyId,
      policyConfigHash: policy.policyConfigHash,
      minStreak: streak,
      minProvenance: draft.minProvenance,
      grantTtlSecs: days * 86400,
    },
  };
}
