/**
 * What every policy-console screen shares: the context carrying the registry
 * data and the connected wallet's standing, and the small pieces used on more
 * than one screen. Kept apart from `PolicyConsole.tsx`, which composes the
 * screens, so no screen imports the file that imports it.
 */

import { createContext, useContext, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { useConnect, useDisconnect, useSwitchChain } from "wagmi";
import type { UseQueryResult } from "@tanstack/react-query";
import { chainName, shortAddress } from "./policyModel";
import { REGISTRY_CHAIN_ID, type RegistryOverview, type useOwnership } from "./registry";

export const CONSOLE_ROOT = "/console/policies";

interface ConsoleContext {
  registry: UseQueryResult<RegistryOverview>;
  who: ReturnType<typeof useOwnership>;
}

export const ConsoleCtx = createContext<ConsoleContext | null>(null);

export function useConsole(): ConsoleContext {
  const value = useContext(ConsoleCtx);
  if (!value) throw new Error("useConsole outside the policy console");
  return value;
}

export function LockIcon({ label, size = 14 }: { label?: string; size?: number }) {
  return (
    <svg
      role={label ? "img" : undefined}
      aria-label={label}
      aria-hidden={label ? undefined : true}
      width={size}
      height={size}
      viewBox="0 0 18 18"
      fill="none"
      stroke="currentColor"
      strokeWidth="2.2"
      strokeLinecap="round"
      strokeLinejoin="round"
      style={{ color: "#4f5e59", flex: "none" }}
    >
      <rect x="3.5" y="8" width="11" height="7.5" rx="1.5" />
      <path d="M6 8V5.5a3 3 0 0 1 6 0V8" />
    </svg>
  );
}

/** Connect buttons, one per available wallet. */
export function ConnectButtons({ primary = false }: { primary?: boolean }) {
  const { connectors, connect, isPending, error } = useConnect();
  return (
    <>
      {connectors.map((connector) => (
        <button
          key={connector.uid}
          type="button"
          className={`pc-btn small ${primary ? "primary" : "outline"}`}
          disabled={isPending}
          onClick={() => connect({ connector, chainId: REGISTRY_CHAIN_ID })}
        >
          {connector.id === "mock"
            ? "Connect development wallet"
            : connector.name === "Injected"
              ? "Connect wallet"
              : `Connect ${connector.name}`}
        </button>
      ))}
      {error && <span className="pc-error">{error.message.split("\n")[0]}</span>}
    </>
  );
}

/** Shown wherever a wallet on the wrong network would otherwise fail to send. */
export function WrongChainBanner() {
  const { who } = useConsole();
  const { switchChain, isPending } = useSwitchChain();
  if (!who.wrongChain) return null;
  return (
    <div className="pc-banner warn" role="status">
      <span>
        Your wallet is on a different network. The policy registry is on {chainName(REGISTRY_CHAIN_ID)}.
      </span>
      <button
        type="button"
        className="pc-btn small outline"
        disabled={isPending}
        onClick={() => switchChain({ chainId: REGISTRY_CHAIN_ID })}
      >
        Switch network
      </button>
    </div>
  );
}

/** The view-only card: this wallet cannot create or change policies. */
export function NotOwnerCard() {
  const { registry, who } = useConsole();
  const { disconnect } = useDisconnect();
  return (
    <main className="pc-main narrow">
      <section className="pc-card" style={{ padding: 40 }}>
        <span className="pc-chip big viewonly" style={{ alignSelf: "flex-start", minHeight: 32, fontSize: 14 }}>
          View only
        </span>
        <h1 style={{ fontSize: 30 }}>
          {who.isConnected ? "This wallet can't create policies" : "Connect the owner's wallet"}
        </h1>
        <p className="pc-lede">
          Only the registry owner can create a policy or change one.
          {who.isConnected && who.address && <> You are connected as {shortAddress(who.address)}.</>}
          {registry.data && <> The owner is {shortAddress(registry.data.owner)}.</>}
        </p>
        <p className="pc-lede">You can still look at every policy and its lists.</p>
        <div className="pc-actions">
          {who.isConnected ? (
            <button type="button" className="pc-btn primary" onClick={() => disconnect()}>
              Switch wallet
            </button>
          ) : (
            <ConnectButtons primary />
          )}
          <Link to={CONSOLE_ROOT} className="pc-btn outline">
            View policies
          </Link>
        </div>
      </section>
    </main>
  );
}

/** Loading and failure states shared by every screen that needs the registry. */
export function RegistryGate({ children }: { children: (data: RegistryOverview) => ReactNode }) {
  const { registry } = useConsole();
  if (registry.data) return <>{children(registry.data)}</>;
  return (
    <main className="pc-main">
      {registry.isError ? (
        <div className="pc-banner bad" role="alert">
          <span>
            The registry on {chainName(REGISTRY_CHAIN_ID)} could not be read. Check that the address and network
            are right and that the network is reachable.
          </span>
          <button type="button" className="pc-btn small outline" onClick={() => registry.refetch()}>
            Try again
          </button>
        </div>
      ) : (
        <p className="pc-muted" role="status">
          Reading the registry…
        </p>
      )}
    </main>
  );
}
