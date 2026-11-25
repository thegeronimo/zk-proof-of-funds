// The only module that touches the proving core. Real or mock implementations
// are chosen here, once. To integrate the real core, nothing else should need
// to change: the real branch already calls src/core/index.
//
// Mock mode (`?mock=<scenario>`) is available in dev builds, or in a build made
// with VITE_ENABLE_MOCK=1. A production build without that flag ignores
// `?mock=`, so a crafted link cannot make the real page show fake results.

import * as core from "../core/index";
import type { ProverLink } from "../core/index";
import type { ProofRequest, ProverCore, PublishedRoot, WalletConnector } from "../core/types";
import { findSource, mergeSources, parseAllowedOracles, parseAllowedPublishers, type AllowedOracle } from "./config";
import * as mock from "./mock";
import { createDevConnector, devKeyFromSearch, watchWallets, type WalletChoice } from "./wallet";

export type AppLink = ProverLink & { /** Optional human threshold, e.g. "10 ETH". Mock data only today. */ label?: string };

export interface Services {
  /** Scenario name when running on mock data, else null. */
  mock: string | null;
  /** From VITE_RPC_URL, never from the link. Empty when unset. */
  rpcUrl: string;
  /**
   * From VITE_ALLOWED_ORACLES (`<chainId>:<0x address>,...`) and VITE_ALLOWED_PUBLISHERS
   * (`<chainId>:<0x address>=<log URL>,...`), never from the link. The published root is only
   * read from, and trusted for, a source on this list. Empty fails closed.
   */
  allowedOracles: AllowedOracle[];
  parseLink(hash: string): AppLink;
  typedDataFor(request: ProofRequest): unknown;
  readPublishedRoot(rpcUrl: string, request: ProofRequest): Promise<PublishedRoot>;
  createCore(): ProverCore;
  /**
   * The wallet extensions in this browser, kept current. Calls back at once
   * and whenever one announces itself; returns a stop function.
   */
  watchWallets(onChange: (wallets: WalletChoice[]) => void): () => void;
  /**
   * The address whose key made the signature, or null when that cannot be
   * told (mock data). Throws when the signature is not an ordinary one.
   */
  signerOf(request: ProofRequest, signature: `0x${string}`): Promise<`0x${string}` | null>;
  /** Development-key connector; null unless a dev build was opened with `devkey=<64 hex>`. */
  dev: WalletConnector | null;
}

export function getServices(search: string = globalThis.location?.search ?? ""): Services {
  const scenario = mock.parseScenario(search);
  const mockAllowed = import.meta.env.DEV || import.meta.env.VITE_ENABLE_MOCK === "1";
  const key = import.meta.env.DEV ? devKeyFromSearch(search) : null;
  const dev = key ? createDevConnector(key) : null;

  if (scenario && mockAllowed) {
    return {
      mock: scenario,
      rpcUrl: "mock://rpc",
      allowedOracles: [mock.MOCK_ALLOWED_ORACLE],
      parseLink: () => mock.mockLink(scenario),
      typedDataFor: mock.mockTypedData,
      readPublishedRoot: (_rpc, request) => mock.mockReadPublishedRoot(scenario, request),
      createCore: () => mock.createMockCore(scenario),
      watchWallets: (onChange) => {
        onChange([{ key: "mock", name: "Browser wallet", icon: null, connector: mock.createMockWallet() }]);
        return () => undefined;
      },
      signerOf: async () => null,
      dev,
    };
  }
  const allowedOracles = mergeSources(
    parseAllowedOracles(import.meta.env.VITE_ALLOWED_ORACLES as string | undefined),
    parseAllowedPublishers(import.meta.env.VITE_ALLOWED_PUBLISHERS as string | undefined),
  );
  return {
    mock: null,
    rpcUrl: (import.meta.env.VITE_RPC_URL as string | undefined) ?? "",
    allowedOracles,
    parseLink: (hash) => core.parseProverLink(hash),
    typedDataFor: core.typedDataFor,
    // Which check applies is decided by this build's allowlist, never by the link.
    readPublishedRoot: (rpcUrl, request) => {
      const source = findSource(allowedOracles, request.chainId, request.oracle);
      return source?.logUrl
        ? core.readSignedRoot(source.logUrl, source.oracle, request)
        : core.readPublishedRoot(rpcUrl, request);
    },
    createCore: core.createProverCore,
    watchWallets: (onChange) => watchWallets(onChange),
    signerOf: core.signerAddressOf,
    dev,
  };
}
