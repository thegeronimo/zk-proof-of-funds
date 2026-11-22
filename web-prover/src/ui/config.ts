// Build-time configuration parsing. Pure, so tests can cover it.
//
// The oracle address comes from the (attacker-controllable) link, so the page
// only trusts the "published root" check against an oracle it was built to
// trust. VITE_ALLOWED_ORACLES is a comma-separated list of
// `<chainId>:<0x oracle address>` pairs.

import type { Hex } from "../core/types";

export interface AllowedOracle {
  chainId: number;
  /** Lowercase 0x + 40 hex. A contract's address, or a publisher key's when `logUrl` is set. */
  oracle: Hex;
  /**
   * Set for a publisher-signed list log (VITE_ALLOWED_PUBLISHERS): where this
   * build fetches that publisher's log. Absent for an oracle contract.
   */
  logUrl?: string;
}

const ENTRY = /^(\d{1,15}):(0x[0-9a-fA-F]{40})$/;

/**
 * Parse the allowlist. Malformed entries are dropped (never guessed at), so a
 * typo can only make the list smaller, which fails closed. Whitespace around
 * entries is ignored; an unset or empty value gives an empty list.
 */
export function parseAllowedOracles(raw: string | undefined | null): AllowedOracle[] {
  if (!raw) return [];
  const out: AllowedOracle[] = [];
  for (const part of raw.split(",")) {
    const m = ENTRY.exec(part.trim());
    if (!m) continue;
    const chainId = Number(m[1]);
    if (!Number.isSafeInteger(chainId) || chainId <= 0) continue;
    out.push({ chainId, oracle: (m[2] as string).toLowerCase() as Hex });
  }
  return out;
}

const PUBLISHER = /^(\d{1,15}):(0x[0-9a-fA-F]{40})=(.+)$/;

/**
 * Parse VITE_ALLOWED_PUBLISHERS: comma-separated `<chainId>:<0x publisher address>=<log URL>`.
 * The log URL must be absolute http(s), or root-relative. Malformed entries are dropped.
 */
export function parseAllowedPublishers(raw: string | undefined | null): AllowedOracle[] {
  if (!raw) return [];
  const out: AllowedOracle[] = [];
  for (const part of raw.split(",")) {
    const m = PUBLISHER.exec(part.trim());
    if (!m) continue;
    const chainId = Number(m[1]);
    if (!Number.isSafeInteger(chainId) || chainId <= 0) continue;
    const url = m[3] as string;
    const rootRelative = url.startsWith("/") && !url.startsWith("//") && !url.includes("\\");
    if (!rootRelative) {
      try {
        const u = new URL(url);
        if (u.protocol !== "https:" && u.protocol !== "http:") continue;
      } catch {
        continue;
      }
    }
    out.push({ chainId, oracle: (m[2] as string).toLowerCase() as Hex, logUrl: url });
  }
  return out;
}

/**
 * One allowlist from both kinds. An address listed as BOTH a contract and a
 * publisher on the same chain is ambiguous, so it is dropped from both: the
 * page must never have to guess which check applies.
 */
export function mergeSources(oracles: AllowedOracle[], publishers: AllowedOracle[]): AllowedOracle[] {
  const key = (a: AllowedOracle) => `${a.chainId}:${a.oracle}`;
  const clash = new Set(oracles.map(key).filter((k) => publishers.some((p) => key(p) === k)));
  return [...oracles, ...publishers].filter((a) => !clash.has(key(a)));
}

/** The allowlist entry for a request's source, if this build trusts it. */
export function findSource(allowed: readonly AllowedOracle[], chainId: number, oracle: string): AllowedOracle | undefined {
  const o = oracle.toLowerCase();
  return allowed.find((a) => a.chainId === chainId && a.oracle === o);
}

export function isAllowedOracle(allowed: readonly AllowedOracle[], chainId: number, oracle: string): boolean {
  const o = oracle.toLowerCase();
  return allowed.some((a) => a.chainId === chainId && a.oracle === o);
}
