/**
 * Pieces every bank-console screen shares. Kept apart from `BankConsole.tsx`,
 * which composes the screens, so no screen imports the file that imports it.
 */

import type { ReactNode } from "react";
import type { StaffApiError } from "./api";
import type { CheckStatus } from "./bankModel";

export const BANK_ROOT = "/console/bank";

const STATUS_LABEL: Record<CheckStatus, string> = {
  confirmed: "Confirmed",
  refused: "Refused",
  waiting: "Waiting for the customer",
  expired: "Never completed",
};

export function StatusChip({ status, big = false }: { status: CheckStatus; big?: boolean }) {
  return <span className={`pc-chip${big ? " big" : ""} bk-${status}`}>{STATUS_LABEL[status]}</span>;
}

export function Loading({ what }: { what: string }) {
  return (
    <main className="pc-main">
      <p className="pc-note" role="status">
        Loading {what}…
      </p>
    </main>
  );
}

export function ErrorCard({ error, retry }: { error: StaffApiError; retry?: () => void }) {
  return (
    <main className="pc-main narrow">
      <section className="pc-card" role="alert">
        <h1 style={{ fontSize: 26 }}>This could not be loaded</h1>
        <p className="pc-lede">{error.message}</p>
        {retry && (
          <div className="pc-actions">
            <button type="button" className="pc-btn outline" onClick={retry}>
              Try again
            </button>
          </div>
        )}
      </section>
    </main>
  );
}

/** A value shown in full, in fixed-width type, that wraps instead of overflowing. */
export function Mono({ children }: { children: ReactNode }) {
  return <span className="bk-mono">{children}</span>;
}

export function CopyRow({ label, value }: { label: string; value: string }) {
  return (
    <div className="pc-field">
      <span className="pc-label">{label}</span>
      <div className="pc-code-row">
        <code className="pc-code">{value}</code>
        <button
          type="button"
          className="pc-btn small outline"
          onClick={() => void navigator.clipboard?.writeText(value)}
          aria-label={`Copy ${label}`}
        >
          Copy
        </button>
      </div>
    </div>
  );
}
