// Wallet discovery (EIP-6963) and the provider connector, driven by fake
// providers. One test signs with the fixture's development key behind a fake
// provider and checks the core recovers the same address.
import { describe, expect, it } from "vitest";
import { privateKeyToAccount } from "viem/accounts";
import { signerAddressOf, typedDataFor } from "../core/index";
import { loadFixture } from "../core/testutil";
import { signFailureMessage } from "./flow";
import { createProviderConnector, forViem, watchWallets, type TypedData, type WalletChoice } from "./wallet";

type Call = { method: string; params?: unknown[] };
const rpcError = (code: number, message = "wallet error") => Object.assign(new Error(message), { code });
const ICON = "data:image/svg+xml;base64,PHN2Zy8+";

function provider(handle: (c: Call) => unknown) {
  const calls: Call[] = [];
  return {
    calls,
    async request(c: Call) {
      calls.push(c);
      return handle(c);
    },
  };
}

function announce(target: EventTarget, info: Record<string, unknown>, p: unknown = provider(() => null)) {
  target.dispatchEvent(new CustomEvent("eip6963:announceProvider", { detail: { info, provider: p } }));
}

function watch(target: EventTarget, legacy: ReturnType<typeof provider> | null = null) {
  const seen: WalletChoice[][] = [];
  const stop = watchWallets((w) => seen.push(w), target, () => legacy);
  return { seen, stop, last: () => seen[seen.length - 1] };
}

describe("wallet discovery", () => {
  it("asks wallets to announce themselves, and lists late and repeated announcements once", () => {
    const target = new EventTarget();
    let asked = 0;
    target.addEventListener("eip6963:requestProvider", () => {
      asked++;
      announce(target, { uuid: "a", name: "MetaMask", icon: ICON, rdns: "io.metamask" });
    });
    const w = watch(target);
    expect(asked).toBe(1);
    expect(w.last().map((c) => c.name)).toEqual(["MetaMask"]);
    announce(target, { uuid: "b", name: "Rabby Wallet", icon: ICON, rdns: "io.rabby" }); // late
    announce(target, { uuid: "a", name: "MetaMask", icon: ICON, rdns: "io.metamask" }); // again
    expect(w.last().map((c) => [c.key, c.name])).toEqual([["a", "MetaMask"], ["b", "Rabby Wallet"]]);
    w.stop();
    announce(target, { uuid: "c", name: "Late", icon: ICON });
    expect(w.last()).toHaveLength(2);
  });

  it("asks no wallet for anything until one is picked", async () => {
    const target = new EventTarget();
    const p = provider(() => ["0x" + "ab".repeat(20)]);
    const legacy = provider(() => null);
    const w = watch(target, legacy);
    announce(target, { uuid: "a", name: "W", icon: ICON }, p);
    expect(p.calls).toEqual([]);
    expect(legacy.calls).toEqual([]);
    expect(await w.last()[0].connector.connect()).toBe("0x" + "ab".repeat(20));
    expect(p.calls.map((c) => c.method)).toEqual(["eth_requestAccounts"]);
  });

  it("offers the browser's default wallet only when nothing announces", () => {
    const none = watch(new EventTarget());
    expect(none.last()).toEqual([]);

    const target = new EventTarget();
    const w = watch(target, provider(() => null));
    expect(w.last().map((c) => [c.key, c.name])).toEqual([["legacy", "Browser wallet"]]);
    announce(target, { uuid: "a", name: "W", icon: ICON });
    expect(w.last().map((c) => c.key)).toEqual(["a"]);
  });

  it("does not trust what a wallet says about itself", () => {
    const target = new EventTarget();
    const w = watch(target);
    announce(target, { uuid: "a", name: "x".repeat(500), icon: "https://tracker.example/pixel.png" });
    announce(target, { uuid: "b", name: "Evil", icon: "javascript:alert(1)" });
    announce(target, { uuid: "c", name: "  Line\nbreak ", icon: "data:text/html,<script>1</script>" });
    announce(target, { uuid: "d", name: "", icon: ICON });
    announce(target, { name: "no uuid", icon: ICON });
    announce(target, { uuid: "e", name: "No provider", icon: ICON }, {});
    target.dispatchEvent(new CustomEvent("eip6963:announceProvider", { detail: null }));
    const got = w.last();
    expect(got.map((c) => c.key)).toEqual(["a", "b", "c"]);
    expect(got[0].name).toHaveLength(40);
    expect(got[2].name).toBe("Line break");
    expect(got.map((c) => c.icon)).toEqual([null, null, null]);
  });
});

describe("the provider connector", () => {
  const ADDRESS = ("0x" + "ab".repeat(20)) as `0x${string}`;
  const SIG = "0x" + "11".repeat(65);
  const typed = (chainId: unknown) => ({ domain: { chainId }, message: {} });

  it("signs straight away when the wallet accepts, without touching the network", async () => {
    const p = provider(() => SIG);
    expect(await createProviderConnector(() => p).signRequest(ADDRESS, typed(1))).toBe(SIG);
    expect(p.calls.map((c) => c.method)).toEqual(["eth_signTypedData_v4"]);
    expect(p.calls[0].params).toEqual([ADDRESS, JSON.stringify(typed(1))]);
  });

  it("passes a refusal through with its code, and does not ask twice", async () => {
    const p = provider(() => {
      throw rpcError(4001);
    });
    await expect(createProviderConnector(() => p).signRequest(ADDRESS, typed(1))).rejects.toMatchObject({ code: 4001 });
    expect(p.calls).toHaveLength(1);
  });

  it("moves a wallet on the wrong network, then asks once more", async () => {
    let chain = 1;
    const p = provider((c) => {
      if (c.method === "eth_chainId") return `0x${chain.toString(16)}`;
      if (c.method === "wallet_switchEthereumChain") return void (chain = 31337);
      if (chain !== 31337) throw rpcError(-32603, "chainId must match");
      return SIG;
    });
    expect(await createProviderConnector(() => p).signRequest(ADDRESS, typed("31337"))).toBe(SIG);
    expect(p.calls.map((c) => c.method)).toEqual(["eth_signTypedData_v4", "eth_chainId", "wallet_switchEthereumChain", "eth_signTypedData_v4"]);
    expect(p.calls[2].params).toEqual([{ chainId: "0x7a69" }]);
  });

  it("does not switch or retry when the wallet is already on the right network", async () => {
    const p = provider((c) => {
      if (c.method === "eth_chainId") return "0x1";
      throw rpcError(-32603, "something else");
    });
    await expect(createProviderConnector(() => p).signRequest(ADDRESS, typed(1))).rejects.toMatchObject({ code: -32603 });
    expect(p.calls.map((c) => c.method)).toEqual(["eth_signTypedData_v4", "eth_chainId"]);
  });

  it("never adds a network: an unknown one is reported, a refused switch stays a refusal", async () => {
    const run = async (switchCode: number) => {
      const p = provider((c) => {
        if (c.method === "eth_chainId") return "0x1";
        throw rpcError(c.method === "wallet_switchEthereumChain" ? switchCode : -32603);
      });
      const err = await createProviderConnector(() => p).signRequest(ADDRESS, typed(31337)).catch((e) => e);
      expect(p.calls.some((c) => c.method === "wallet_addEthereumChain")).toBe(false);
      expect(p.calls.filter((c) => c.method === "eth_signTypedData_v4")).toHaveLength(1);
      return err;
    };
    const unknown = await run(4902);
    expect(unknown.name).toBe("WrongNetworkError");
    expect(unknown.chainId).toBe(31337);
    expect((await run(4001)).code).toBe(4001);
    expect(signFailureMessage("network", 31337)).toContain("chain 31337");
  });

  it("a real key behind a provider gives a signature the core attributes to that wallet", async () => {
    const { request, devKey } = loadFixture();
    const account = privateKeyToAccount(devKey);
    const p = provider(async (c) => {
      if (c.method === "eth_requestAccounts") return [account.address]; // checksummed, as wallets return it
      if (c.method !== "eth_signTypedData_v4") throw rpcError(-32601);
      return account.signTypedData(forViem(JSON.parse((c.params as string[])[1])) as never);
    });
    const c = createProviderConnector(() => p);
    const address = await c.connect();
    expect(address).toBe(account.address.toLowerCase());
    const sig = await c.signRequest(address, typedDataFor(request));
    expect(await signerAddressOf(request, sig)).toBe(address);
    // A signature by another key is attributed to another address; a non-signature is refused.
    const other = await privateKeyToAccount(("0x" + "07".repeat(32)) as `0x${string}`).signTypedData(
      forViem(typedDataFor(request) as TypedData) as never,
    );
    expect(await signerAddressOf(request, other)).not.toBe(address);
    await expect(signerAddressOf(request, ("0x" + "00".repeat(65)) as `0x${string}`)).rejects.toThrow();
  });
});
