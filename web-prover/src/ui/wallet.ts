// The two real wallet connectors. Nothing here logs, stores or transmits the
// address or signature: they are returned to the caller and nowhere else.

import { privateKeyToAccount } from "viem/accounts";
import type { Hex, WalletConnector } from "../core/types";

export class NoWalletError extends Error {
  constructor() {
    super("No browser wallet was found in this browser.");
    this.name = "NoWalletError";
  }
}

interface Eip1193 {
  request(args: { method: string; params?: unknown[] }): Promise<unknown>;
}

function injectedProvider(): Eip1193 | null {
  const eth = (globalThis as { ethereum?: Eip1193 }).ethereum;
  return eth && typeof eth.request === "function" ? eth : null;
}

export function hasInjectedWallet(): boolean {
  return injectedProvider() !== null;
}

const isAddress = (x: unknown): x is Hex => typeof x === "string" && /^0x[0-9a-fA-F]{40}$/.test(x);

/** EIP-1193 browser extension wallet. */
export function createInjectedConnector(): WalletConnector {
  return {
    id: "injected",
    async connect() {
      const eth = injectedProvider();
      if (!eth) throw new NoWalletError();
      const accounts = await eth.request({ method: "eth_requestAccounts" });
      const first = Array.isArray(accounts) ? accounts[0] : undefined;
      if (!isAddress(first)) throw new Error("The wallet did not return an account.");
      return first.toLowerCase() as Hex;
    },
    async signRequest(address, typedData) {
      const eth = injectedProvider();
      if (!eth) throw new NoWalletError();
      const sig = await eth.request({
        method: "eth_signTypedData_v4",
        params: [address, JSON.stringify(typedData)],
      });
      if (typeof sig !== "string") throw new Error("The wallet did not return a signature.");
      return sig as Hex;
    },
  };
}

/** `devkey=<64 hex>` from the query string, or null. Only meaningful in dev builds. */
export function devKeyFromSearch(search: string): Hex | null {
  const v = new URLSearchParams(search).get("devkey");
  if (!v || !/^(0x)?[0-9a-fA-F]{64}$/.test(v)) return null;
  return (v.startsWith("0x") ? v : `0x${v}`) as Hex;
}

type TypedData = {
  domain: Record<string, unknown>;
  types: Record<string, { name: string; type: string }[]>;
  primaryType: string;
  message: Record<string, unknown>;
};

/** viem wants uint fields as bigint; the wallet-facing JSON carries decimal strings. */
function forViem(td: TypedData) {
  const { EIP712Domain: _domain, ...types } = td.types;
  void _domain;
  const message: Record<string, unknown> = { ...td.message };
  for (const f of types[td.primaryType] ?? []) {
    if (f.type.startsWith("uint") && typeof message[f.name] !== "bigint") {
      message[f.name] = BigInt(message[f.name] as string | number);
    }
  }
  const domain = { ...td.domain };
  if (domain.chainId !== undefined) domain.chainId = BigInt(domain.chainId as string | number);
  return { domain, types, primaryType: td.primaryType, message };
}

/** Development key: signs locally with viem. Dev builds only (the caller gates this). */
export function createDevConnector(privateKey: Hex): WalletConnector {
  const account = privateKeyToAccount(privateKey);
  return {
    id: "dev",
    async connect() {
      return account.address.toLowerCase() as Hex;
    },
    async signRequest(_address, typedData) {
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      return account.signTypedData(forViem(typedData as TypedData) as any);
    },
  };
}
