/**
 * The bank console: where a relying party's staff decide what customers must
 * prove, and see what happened to each proof.
 *
 * It talks only to the bank's own verifier service
 * (`crates/modea-verifier`), through that service's staff routes. It needs no
 * wallet and reads nothing from a chain: the verifier is what decides, so the
 * console shows what the verifier sees.
 */

import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Link, NavLink, Route, Routes, useLocation } from "react-router-dom";
import { useQueryClient } from "@tanstack/react-query";
import { SessionCtx, StaffApiError, VERIFIER_BASE, staffFetch, storeToken, storedToken, useOverview } from "./api";
import type { Overview } from "./bankModel";
import { BANK_ROOT } from "./shell";
import Requirements from "./Requirements";
import NewRequirement from "./NewRequirement";
import { CheckDetailPage, ChecksPage } from "./Checks";
import Integrate from "./Integrate";
import "../console/console.css";
import "./bank.css";

export { BANK_ROOT };

const FONT_LINK_ID = "policy-console-fonts";
const FONT_HREF =
  "https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600&family=Space+Grotesk:wght@500;600&display=swap";

const TABS = [
  { to: BANK_ROOT, label: "Requirements", end: true },
  { to: `${BANK_ROOT}/checks`, label: "Checks", end: false },
  { to: `${BANK_ROOT}/integrate`, label: "Add it to your site", end: false },
];

function Brand() {
  return (
    <div className="pc-brand">
      <Link to={BANK_ROOT}>
        <svg aria-hidden="true" width="26" height="26" viewBox="0 0 26 26" fill="none" stroke="#0E5A4B" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
          <path d="M13 2.5l8.5 3.2v6.6c0 5-3.4 9.2-8.5 11.2-5.1-2-8.5-6.2-8.5-11.2V5.7z" />
          <path d="M9 13.2l2.8 2.8 5.2-5.6" />
        </svg>
        <span>Proof of Funds</span>
      </Link>
      <span className="pc-brand-sub">Bank console</span>
    </div>
  );
}

function BankBar({ signOut }: { signOut: () => void }) {
  const overview = useOverview();
  const { pathname } = useLocation();
  return (
    <header className="pc-bar">
      <div className="pc-bar-in">
        <Brand />
        <nav className="bk-tabs" aria-label="Sections">
          {TABS.map((tab) => (
            <NavLink
              key={tab.to}
              to={tab.to}
              end={tab.end}
              className={({ isActive }) =>
                // "Set up a requirement" belongs to the first tab.
                `bk-tab${isActive || (tab.end && pathname === `${BANK_ROOT}/new`) ? " on" : ""}`
              }
            >
              {tab.label}
            </NavLink>
          ))}
        </nav>
        <div className="pc-who">
          {overview.data && <span className="pc-chip big owner">{overview.data.relyingParty}</span>}
          <button type="button" className="pc-btn small plain" onClick={signOut}>
            Sign out
          </button>
        </div>
      </div>
    </header>
  );
}

function SignIn({ onToken }: { onToken: (token: string) => void }) {
  const [value, setValue] = useState("");
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);

  async function submit(event: FormEvent) {
    event.preventDefault();
    const token = value.trim();
    if (!token) {
      setProblem("Enter the staff token.");
      return;
    }
    setBusy(true);
    setProblem(null);
    try {
      await staffFetch<Overview>(token, "/overview");
      onToken(token);
    } catch (err) {
      const e = err as StaffApiError;
      setProblem(e.status === 401 ? "That token was not accepted." : e.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <header className="pc-bar">
        <div className="pc-bar-in">
          <Brand />
        </div>
      </header>
      <main className="pc-main narrow">
        <form className="pc-card" onSubmit={submit} noValidate>
          <div className="pc-head">
            <h1 style={{ fontSize: 30 }}>Staff sign-in</h1>
            <p className="pc-lede">
              This console manages what your customers are asked to prove and shows the result of each proof. Enter the
              staff token your verifier service was started with.
            </p>
          </div>
          <div className="pc-field">
            <label className="pc-label" htmlFor="bk-token">
              Staff token
            </label>
            <input
              id="bk-token"
              className="pc-input mono"
              type="password"
              autoComplete="off"
              value={value}
              onChange={(e) => setValue(e.target.value)}
              aria-invalid={problem ? true : undefined}
              aria-describedby="bk-token-help"
            />
            {problem && (
              <span className="pc-error" role="alert">
                {problem}
              </span>
            )}
            <span id="bk-token-help" className="pc-hint">
              Kept for this browser tab only and sent to <code>{VERIFIER_BASE}</code>. It stands in for a real staff
              sign-in, which this project does not have yet.
            </span>
          </div>
          <div className="pc-actions">
            <button type="submit" className="pc-btn primary" disabled={busy}>
              {busy ? "Checking…" : "Sign in"}
            </button>
          </div>
        </form>
      </main>
    </>
  );
}

export default function BankConsole() {
  const [token, setToken] = useState<string | null>(() => storedToken());
  const client = useQueryClient();

  const signIn = useCallback((next: string) => {
    storeToken(next);
    setToken(next);
  }, []);
  const signOut = useCallback(() => {
    storeToken(null);
    setToken(null);
    client.removeQueries({ queryKey: ["bank"] });
  }, [client]);

  const { pathname } = useLocation();
  useEffect(() => {
    window.scrollTo(0, 0);
  }, [pathname]);

  // The console's typefaces are requested only here, so the rest of the app
  // never contacts the font host.
  useEffect(() => {
    if (document.getElementById(FONT_LINK_ID)) return;
    const link = document.createElement("link");
    link.id = FONT_LINK_ID;
    link.rel = "stylesheet";
    link.href = FONT_HREF;
    document.head.appendChild(link);
  }, []);

  useEffect(() => {
    const previous = document.title;
    document.title = "Bank console";
    return () => {
      document.title = previous;
    };
  }, []);

  return (
    <div className="pc">
      {token === null ? (
        <SignIn onToken={signIn} />
      ) : (
        <SessionCtx.Provider value={{ token, signOut }}>
          <BankBar signOut={signOut} />
          <Routes>
            <Route index element={<Requirements />} />
            <Route path="new" element={<NewRequirement />} />
            <Route path="checks" element={<ChecksPage />} />
            <Route path="checks/:challenge" element={<CheckDetailPage />} />
            <Route path="integrate" element={<Integrate />} />
          </Routes>
        </SessionCtx.Provider>
      )}
      <footer className="pc-main" style={{ paddingTop: 0 }}>
        <p className="pc-note">
          Protocol simulation. The verifier checks real proofs, but it reads published lists from a file, not from a
          chain, and its customer and staff sign-ins are stand-ins. Do not rely on a result shown here.
        </p>
      </footer>
    </div>
  );
}
