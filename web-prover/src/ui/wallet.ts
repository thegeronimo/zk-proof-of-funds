// The real wallet connectors and the list of wallets to pick from. Nothing here logs, stores or transmits the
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

const isAddress = (x: unknown): x is Hex => typeof x === "string" && /^0x[0-9a-fA-F]{40}$/.test(x);

const codeOf = (e: unknown) => (e && typeof e === "object" ? (e as { code?: unknown }).code : undefined);

/** The wallet is set to another network and could not be moved to the request's. */
export class WrongNetworkError extends Error {
  constructor(readonly chainId: number) {
    super(`The wallet is on a different network from the request (chain ${chainId}).`);
    this.name = "WrongNetworkError";
  }
}

function chainOf(typedData: unknown): number | null {
  const v = (typedData as { domain?: { chainId?: unknown } } | null)?.domain?.chainId;
  const n = typeof v === "number" ? v : typeof v === "string" && /^\d+$/.test(v) ? Number(v) : NaN;
  return Number.isSafeInteger(n) && n > 0 ? n : null;
}

/**
 * A connector over one EIP-1193 provider. `get` is called at each use, so a
 * provider that goes away is noticed. Wallet errors pass through unchanged
 * (the caller reads code 4001 as "the person said no").
 */
export function createProviderConnector(get: () => Eip1193 | null): WalletConnector {
  const signOnce = async (eth: Eip1193, address: Hex, typedData: unknown) => {
    const sig = await eth.request({ method: "eth_signTypedData_v4", params: [address, JSON.stringify(typedData)] });
    if (typeof sig !== "string") throw new Error("The wallet did not return a signature.");
    return sig as Hex;
  };
  return {
    id: "injected",
    async connect() {
      const eth = get();
      if (!eth) throw new NoWalletError();
      const accounts = await eth.request({ method: "eth_requestAccounts" });
      const first = Array.isArray(accounts) ? accounts[0] : undefined;
      if (!isAddress(first)) throw new Error("The wallet did not return an account.");
      return first.toLowerCase() as Hex;
    },
    async signRequest(address, typedData) {
      const eth = get();
      if (!eth) throw new NoWalletError();
      try {
        return await signOnce(eth, address, typedData);
      } catch (e) {
        // Some wallets refuse typed data for a chain other than the one they
        // are set to. Nothing is read from the error's text: the wallet is
        // asked which chain it is on, moved if that differs, and asked once more.
        if (codeOf(e) === 4001) throw e;
        const wanted = chainOf(typedData);
        if (wanted === null) throw e;
        let current: number;
        try {
          current = Number(BigInt((await eth.request({ method: "eth_chainId" })) as string));
        } catch {
          throw e;
        }
        if (current === wanted) throw e;
        try {
          await eth.request({ method: "wallet_switchEthereumChain", params: [{ chainId: `0x${wanted.toString(16)}` }] });
        } catch (sw) {
          if (codeOf(sw) === 4001) throw sw;
          // Unknown network (4902) or no support for switching. The network is
          // never added from here: its details would come from the link.
          throw new WrongNetworkError(wanted);
        }
        return await signOnce(eth, address, typedData);
      }
    },
  };
}

/** The browser's default extension wallet (`window.ethereum`). Used only when no wallet announces itself. */
export function createInjectedConnector(): WalletConnector {
  return createProviderConnector(injectedProvider);
}

// ---- wallet discovery (EIP-6963)

/** One wallet the customer can pick. `icon` is a `data:image/` URI or null. */
export interface WalletChoice {
  key: string;
  name: string;
  icon: string | null;
  connector: WalletConnector;
}

const MAX_NAME = 40;
const MAX_ICON = 200_000;
const MAX_WALLETS = 12;

/** Name and icon come from the extension: text is trimmed and capped, the icon must be an image data URI. */
function choiceFrom(detail: unknown): WalletChoice | null {
  const d = detail as { info?: { uuid?: unknown; name?: unknown; icon?: unknown }; provider?: Eip1193 } | null;
  const info = d?.info;
  const provider = d?.provider;
  if (!info || !provider || typeof provider.request !== "function") return null;
  if (typeof info.uuid !== "string" || !info.uuid || info.uuid.length > 100) return null;
  if (typeof info.name !== "string") return null;
  // eslint-disable-next-line no-control-regex
  const name = info.name.replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, MAX_NAME);
  if (!name) return null;
  const icon =
    typeof info.icon === "string" && info.icon.length <= MAX_ICON && /^data:image\/(png|svg\+xml|jpeg|webp|gif)[;,]/.test(info.icon)
      ? info.icon
      : null;
  return { key: info.uuid, name, icon, connector: createProviderConnector(() => provider) };
}

/**
 * Lists the wallet extensions in this browser and keeps the list current:
 * `onChange` is called at once and again whenever a wallet announces itself.
 * Only the standard announcement events are used. No wallet is asked for
 * anything until the customer picks it. When nothing announces, the browser's
 * default wallet (if any) is offered as "Browser wallet". Returns a stop function.
 */
export function watchWallets(
  onChange: (wallets: WalletChoice[]) => void,
  target: EventTarget | undefined = (globalThis as { window?: EventTarget }).window,
  legacy: () => Eip1193 | null = injectedProvider,
): () => void {
  const found = new Map<string, WalletChoice>();
  const emit = () => {
    if (found.size > 0) return onChange([...found.values()]);
    onChange(legacy() ? [{ key: "legacy", name: "Browser wallet", icon: null, connector: createProviderConnector(legacy) }] : []);
  };
  const onAnnounce = (ev: Event) => {
    const c = choiceFrom((ev as CustomEvent).detail);
    if (!c || found.has(c.key) || found.size >= MAX_WALLETS) return;
    found.set(c.key, c);
    emit();
  };
  emit();
  if (!target) return () => undefined;
  target.addEventListener("eip6963:announceProvider", onAnnounce);
  target.dispatchEvent(new Event("eip6963:requestProvider"));
  return () => target.removeEventListener("eip6963:announceProvider", onAnnounce);
}

/** `devkey=<64 hex>` from the query string, or null. Only meaningful in dev builds. */
export function devKeyFromSearch(search: string): Hex | null {
  const v = new URLSearchParams(search).get("devkey");
  if (!v || !/^(0x)?[0-9a-fA-F]{64}$/.test(v)) return null;
  return (v.startsWith("0x") ? v : `0x${v}`) as Hex;
}

export type TypedData = {
  domain: Record<string, unknown>;
  types: Record<string, { name: string; type: string }[]>;
  primaryType: string;
  message: Record<string, unknown>;
};

/** viem wants uint fields as bigint; the wallet-facing JSON carries decimal strings. */
export function forViem(td: TypedData) {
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
