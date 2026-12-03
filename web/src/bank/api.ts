/**
 * The verifier's staff API (`crates/modea-verifier/src/staff.rs`).
 *
 * The staff token is typed in by the person using the console and kept for
 * the browser tab only. It is never read from a `VITE_` variable: those are
 * baked into the bundle, where anyone who can load the page could read them.
 */

import { createContext, useContext } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import type { Check, CheckDetail, ListRecord, NewRequirement, Overview, Requirement, TurnedAway } from "./bankModel";

/**
 * Where the verifier is. In development the Vite server forwards `/bank-api`
 * to it (see `vite.config.ts`), so the browser makes same-origin requests
 * and the verifier needs no cross-origin rules.
 */
export const VERIFIER_BASE = (import.meta.env.VITE_BANK_VERIFIER_URL ?? "/bank-api").replace(/\/+$/, "");

const TOKEN_KEY = "zkpof.bank.staffToken";

export function storedToken(): string | null {
  try {
    return sessionStorage.getItem(TOKEN_KEY);
  } catch {
    return null;
  }
}

export function storeToken(token: string | null): void {
  try {
    if (token) sessionStorage.setItem(TOKEN_KEY, token);
    else sessionStorage.removeItem(TOKEN_KEY);
  } catch {
    // Storage unavailable: the token lives in memory for this page only.
  }
}

/** A refusal from the verifier, or a failure to reach it. */
export class StaffApiError extends Error {
  constructor(
    public readonly status: number,
    public readonly code: string,
    message: string
  ) {
    super(message);
    this.name = "StaffApiError";
  }
}

export async function staffFetch<T>(token: string, path: string, init?: { method?: string; body?: unknown }): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`${VERIFIER_BASE}/staff/v1${path}`, {
      method: init?.method ?? "GET",
      headers: {
        authorization: `Bearer ${token}`,
        ...(init?.body === undefined ? {} : { "content-type": "application/json" }),
      },
      body: init?.body === undefined ? undefined : JSON.stringify(init.body),
      cache: "no-store",
    });
  } catch {
    throw new StaffApiError(0, "unreachable", "The verifier service could not be reached.");
  }
  let body: unknown = null;
  try {
    body = await response.json();
  } catch {
    // Not JSON: handled below by status.
  }
  if (response.ok && body !== null) return body as T;
  const error = (body as { error?: { code?: string; message?: string } } | null)?.error;
  if (error?.code) throw new StaffApiError(response.status, error.code, error.message ?? error.code);
  if (response.status === 404) {
    throw new StaffApiError(404, "not_mounted", "The verifier has no staff routes. It was started without a staff token.");
  }
  if (response.status >= 500) {
    throw new StaffApiError(response.status, "unreachable", "The verifier service could not be reached.");
  }
  throw new StaffApiError(response.status, "unexpected", `Unexpected answer from the verifier (HTTP ${response.status}).`);
}

interface Session {
  token: string;
  signOut: () => void;
}

export const SessionCtx = createContext<Session | null>(null);

export function useSession(): Session {
  const value = useContext(SessionCtx);
  if (!value) throw new Error("useSession outside the bank console");
  return value;
}

/** Signs out when the verifier stops accepting the token. */
function useStaffQuery<T>(key: string[], path: string, refetchMs?: number) {
  const { token, signOut } = useSession();
  return useQuery<T, StaffApiError>({
    queryKey: ["bank", ...key],
    queryFn: async () => {
      try {
        return await staffFetch<T>(token, path);
      } catch (err) {
        if (err instanceof StaffApiError && err.status === 401) signOut();
        throw err;
      }
    },
    refetchInterval: refetchMs,
    retry: false,
    staleTime: 2_000,
  });
}

export const useOverview = () => useStaffQuery<Overview>(["overview"], "/overview");

export const useRequirements = () =>
  useStaffQuery<{ requirements: Requirement[]; countedOver: number }>(["requirements"], "/requirements", 10_000);

export const usePolicies = () =>
  useStaffQuery<{ policies: ListRecord[]; headBlock: number }>(["policies"], "/policies");

export const useChecks = () =>
  useStaffQuery<{ checks: Check[]; turnedAway: TurnedAway[]; now: number }>(["checks"], "/checks?limit=200", 5_000);

export const useCheck = (challenge: string) =>
  useStaffQuery<CheckDetail>(["check", challenge], `/checks/${encodeURIComponent(challenge)}`, 5_000);

export function useAddRequirement() {
  const { token } = useSession();
  const client = useQueryClient();
  return useMutation<unknown, StaffApiError, NewRequirement>({
    mutationFn: (body) => staffFetch(token, "/requirements", { method: "POST", body }),
    onSuccess: () => client.invalidateQueries({ queryKey: ["bank", "requirements"] }),
  });
}

export function useRemoveRequirement() {
  const { token } = useSession();
  const client = useQueryClient();
  return useMutation<unknown, StaffApiError, string>({
    mutationFn: (action) => staffFetch(token, `/requirements/${encodeURIComponent(action)}`, { method: "DELETE" }),
    onSuccess: () => client.invalidateQueries({ queryKey: ["bank", "requirements"] }),
  });
}
