/**
 * The policy console: where the registry owner creates and manages policies.
 *
 * It has its own shell rather than the main app's navigation. Anyone can read
 * what it shows (it is all public chain state); the registry itself refuses
 * writes from any wallet but its owner, and the screens say so up front
 * instead of letting a transaction fail.
 */

import { useEffect } from "react";
import { Link, Route, Routes, useLocation } from "react-router-dom";
import { useDisconnect } from "wagmi";
import { POLICY_REGISTRY_ADDRESS } from "../config/contracts";
import { chainName, shortAddress } from "./policyModel";
import { REGISTRY_CHAIN_ID, useOwnership, useRegistry } from "./registry";
import { CONSOLE_ROOT, ConnectButtons, ConsoleCtx, useConsole } from "./shell";
import PolicyList from "./PolicyList";
import PolicyForm from "./PolicyForm";
import PolicyDetail from "./PolicyDetail";
import "./console.css";

export { CONSOLE_ROOT };

const FONT_LINK_ID = "policy-console-fonts";
const FONT_HREF =
  "https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600&family=Space+Grotesk:wght@500;600&display=swap";

function AdminBar() {
  const { registry, who } = useConsole();
  const { disconnect } = useDisconnect();
  return (
    <header className="pc-bar">
      <div className="pc-bar-in">
        <div className="pc-brand">
          <Link to={CONSOLE_ROOT}>
            <svg aria-hidden="true" width="26" height="26" viewBox="0 0 26 26" fill="none" stroke="#0E5A4B" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
              <path d="M13 2.5l8.5 3.2v6.6c0 5-3.4 9.2-8.5 11.2-5.1-2-8.5-6.2-8.5-11.2V5.7z" />
              <path d="M9 13.2l2.8 2.8 5.2-5.6" />
            </svg>
            <span>Proof of Funds</span>
          </Link>
          <span className="pc-brand-sub">Policy console</span>
        </div>
        <div className="pc-who">
          {who.isConnected && who.address ? (
            <>
              {registry.data && (
                <span className={`pc-chip big ${who.isOwner ? "owner" : "viewonly"}`}>
                  {who.isOwner ? "Registry owner" : "View only"}
                </span>
              )}
              <span title={who.address} style={{ fontVariantNumeric: "tabular-nums" }}>
                {shortAddress(who.address)}
              </span>
              <span className="pc-net">{chainName(REGISTRY_CHAIN_ID)}</span>
              <button type="button" className="pc-btn small plain" onClick={() => disconnect()}>
                Disconnect
              </button>
            </>
          ) : (
            <>
              <span className="pc-net">{chainName(REGISTRY_CHAIN_ID)}</span>
              <ConnectButtons />
            </>
          )}
        </div>
      </div>
    </header>
  );
}

function Unconfigured() {
  return (
    <main className="pc-main narrow">
      <section className="pc-card">
        <h1 style={{ fontSize: 30 }}>No policy registry is configured</h1>
        <p className="pc-lede">
          This build does not know where the registry is. Set <code>VITE_POLICY_REGISTRY_ADDRESS</code> and{" "}
          <code>VITE_ORACLE_CHAIN_ID</code>, and <code>VITE_ORACLE_ADDRESS</code> to show published lists.
        </p>
      </section>
    </main>
  );
}

export default function PolicyConsole() {
  const registry = useRegistry();
  const who = useOwnership(registry.data?.owner);

  // Each screen starts at the top, as a page load would.
  const { pathname } = useLocation();
  useEffect(() => {
    window.scrollTo(0, 0);
  }, [pathname]);

  // The console's typefaces are requested only here, so the rest of the app
  // (the prove flow in particular) never contacts the font host.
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
    document.title = "Policy console";
    return () => {
      document.title = previous;
    };
  }, []);

  return (
    <ConsoleCtx.Provider value={{ registry, who }}>
      <div className="pc">
        <AdminBar />
        {POLICY_REGISTRY_ADDRESS === null ? (
          <Unconfigured />
        ) : (
          <Routes>
            <Route index element={<PolicyList />} />
            <Route path="new" element={<PolicyForm mode="create" />} />
            <Route path=":policyId" element={<PolicyDetail />} />
            <Route path=":policyId/edit" element={<PolicyForm mode="edit" />} />
          </Routes>
        )}
        <footer className="pc-main" style={{ paddingTop: 0 }}>
          <p className="pc-note">
            Protocol simulation. The contracts behave as described here, but proof-backed publishing has not yet
            been run end to end against a real verifier.
          </p>
        </footer>
      </div>
    </ConsoleCtx.Provider>
  );
}
