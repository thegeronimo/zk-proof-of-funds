// Build-time configuration parsing. Pure, so tests can cover it.
//
// The oracle address comes from the (attacker-controllable) link, so the page
// only trusts the "published root" check against an oracle it was built to
// trust. VITE_ALLOWED_ORACLES is a comma-separated list of
// `<chainId>:<0x oracle address>` pairs.

import type { Hex } from "../core/types";

export interface AllowedOracle {
  chainId: number;
  /** Lowercase 0x + 40 hex. */
  oracle: Hex;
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

export function isAllowedOracle(allowed: readonly AllowedOracle[], chainId: number, oracle: string): boolean {
  const o = oracle.toLowerCase();
  return allowed.some((a) => a.chainId === chainId && a.oracle === o);
}
