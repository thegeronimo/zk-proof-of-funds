import type { ReactNode } from "react";
import { streakPhrase } from "./flow";
import { ArrowIcon, LockIcon, ShieldIcon } from "./icons";

const STEPS = ["Review", "Connect", "Sign", "Prove"] as const;

/** Every string here that comes from the request is rendered as React text, never as HTML. */
export function TopBar({ bank, step }: { bank: string; step: number }) {
  return (
    <header className="topbar">
      <div className="topbar-inner">
        <div className="brand-group">
          <div className="brand">
            <ShieldIcon color="#0E5A4B" />
            <span className="brand-name">Proof of Funds Prover</span>
          </div>
          <span className="pill">Independent software, not run by {bank}</span>
        </div>
        <ol aria-label="Progress" className="steps">
          {STEPS.map((label, i) => {
            const n = i + 1;
            const cls = n < step ? "done" : n === step ? "current" : "todo";
            return (
              <li key={label} className={`step ${cls}`} aria-current={n === step ? "step" : undefined}>
                <span className="step-mark" aria-hidden="true">
                  {n < step ? "✓" : n}
                </span>
                <span>
                  {label}
                  {n < step && <span className="sr-only"> (done)</span>}
                </span>
              </li>
            );
          })}
        </ol>
      </div>
    </header>
  );
}

export function Ledger({ bank, atLeast, minStreak }: { bank: string; atLeast: string; minStreak: number }) {
  const learns = [
    `A wallet you control is on the published list of wallets holding ${atLeast}`,
    `It qualified at ${streakPhrase(minStreak)}`,
    "You approved this one request",
  ];
  const stays = ["Your wallet address", "Your balance and transaction history", "Your signature", "Which wallet on the list is yours"];
  return (
    <div className="ledger">
      <section className="ledger-top" aria-labelledby="ledger-learns">
        <h2 id="ledger-learns" className="h-side">
          What {bank} learns
        </h2>
        <ul className="ledger-list">
          {learns.map((t) => (
            <li key={t}>
              <ArrowIcon color="#0E5A4B" className="ledger-icon" />
              <span>{t}</span>
            </li>
          ))}
        </ul>
      </section>
      <section className="ledger-dark" aria-labelledby="ledger-stays">
        <h2 id="ledger-stays" className="h-side">
          What never leaves this device
        </h2>
        <ul className="ledger-list">
          {stays.map((t) => (
            <li key={t}>
              <LockIcon color="#9FD8C8" className="ledger-icon" />
              <span>{t}</span>
            </li>
          ))}
        </ul>
      </section>
      <p className="ledger-foot">One wallet can be used for more than one account. This proof does not show whether it has been.</p>
    </div>
  );
}

/** Page frame: top bar, a main card, and the side panel on every screen. */
export function Screen(props: {
  bank: string;
  atLeast: string;
  minStreak: number;
  step: number;
  danger?: boolean;
  mock?: string | null;
  children: ReactNode;
}) {
  return (
    <div className="page">
      {props.mock && (
        <div className="mock-banner" role="note">
          Mock data (scenario: {props.mock}). Nothing on this page is real.
        </div>
      )}
      <TopBar bank={props.bank} step={props.step} />
      <main className="layout">
        <section className={props.danger ? "card card-danger" : "card"}>{props.children}</section>
        <aside className="side" aria-label="What is shared">
          <Ledger bank={props.bank} atLeast={props.atLeast} minStreak={props.minStreak} />
        </aside>
      </main>
    </div>
  );
}

export function Title({ children, size = "lg" }: { children: ReactNode; size?: "xl" | "lg" }) {
  return (
    <h1 id="screen-title" tabIndex={-1} className={size === "xl" ? "h1 h1-xl" : "h1"}>
      {children}
    </h1>
  );
}

export function DefList({ rows }: { rows: { term: string; value: ReactNode; wide?: boolean }[] }) {
  return (
    <dl className="dl">
      {rows.map((r) => (
        <div className="dl-row" key={r.term}>
          <dt>{r.term}</dt>
          <dd>{r.value}</dd>
        </div>
      ))}
    </dl>
  );
}
