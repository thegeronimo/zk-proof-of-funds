/**
 * Reading and writing `PolicyRegistry` for the policy console.
 *
 * Reads are pinned to the registry's chain, never the wallet's: the same
 * address is a different contract on every chain. Writes are simulated first
 * so a revert shows as a sentence before the wallet is asked to sign.
 */

import { useCallback, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useAccount, usePublicClient, useWriteContract } from "wagmi";
import {
  BaseError,
  ContractFunctionRevertedError,
  UserRejectedRequestError,
  parseAbiItem,
  type PublicClient,
} from "viem";
import {
  ORACLE_ADDRESS,
  ORACLE_CHAIN_ID,
  POLICY_REGISTRY_ABI,
  POLICY_REGISTRY_ADDRESS,
  SOLVENT_SET_ORACLE_ABI,
  type OnChainSetEntry,
} from "../config/contracts";
import { POLICIES } from "../config/policies";
import {
  ZERO_ADDRESS,
  explainRevert,
  isAddress,
  type RegistryPolicy,
  type TokenInfo,
} from "./policyModel";

/** The chain the registry is deployed on. Mainnet unless the build says otherwise. */
export const REGISTRY_CHAIN_ID: number = ORACLE_CHAIN_ID ?? 1;

/** First block to search for `PolicyCreated`. Unset means "do not scan logs". */
const DEPLOY_BLOCK: bigint | null = (() => {
  const raw = import.meta.env.VITE_POLICY_REGISTRY_DEPLOY_BLOCK;
  return raw && /^\d+$/.test(raw) ? BigInt(raw) : null;
})();

const LOCAL_CHAIN_ID = 31337;
const LOG_CHUNK = 50_000n;
const MAX_LOG_CHUNKS = 400n;
const RECENT_LISTS = 5;

const POLICY_CREATED = parseAbiItem(
  "event PolicyCreated(bytes32 indexed policyId, address indexed operator)"
);

const ERC20_ABI = [
  { type: "function", name: "symbol", stateMutability: "view", inputs: [], outputs: [{ name: "", type: "string" }] },
  { type: "function", name: "decimals", stateMutability: "view", inputs: [], outputs: [{ name: "", type: "uint8" }] },
] as const;

/** One published list, as far as the console shows it. */
export interface PublishedList {
  index: number;
  entry: OnChainSetEntry;
}

/** Everything the console knows about one policy. */
export interface PolicyRecord {
  id: `0x${string}`;
  policy: RegistryPolicy;
  /** Locked: the rule can no longer change. Set at first publication, or by the owner. */
  frozen: boolean;
  /** The registry's hash of the rule. */
  configHash: `0x${string}`;
  /** The oracle's fuller fingerprint, which each list pins. Null without an oracle. */
  fingerprint: `0x${string}` | null;
  /** Null when no oracle is configured, so lists cannot be read at all. */
  listCount: number | null;
  /** Newest first. */
  recentLists: PublishedList[];
  token: TokenInfo | null;
}

export interface RegistryOverview {
  owner: `0x${string}`;
  blockNumber: bigint;
  policies: PolicyRecord[];
  /** Set when policies created outside the catalog could not be searched for. */
  discoveryNote: string | null;
}

const registry = () => ({ address: POLICY_REGISTRY_ADDRESS!, abi: POLICY_REGISTRY_ABI }) as const;
const oracle = () => ({ address: ORACLE_ADDRESS!, abi: SOLVENT_SET_ORACLE_ABI }) as const;

const REMEMBERED_KEY = "zkpof.policyConsole.ids";

function rememberedIds(): string[] {
  try {
    const raw = JSON.parse(localStorage.getItem(`${REMEMBERED_KEY}.${REGISTRY_CHAIN_ID}`) ?? "[]");
    return Array.isArray(raw) ? raw.filter((id) => typeof id === "string" && /^0x[0-9a-f]{64}$/.test(id)) : [];
  } catch {
    return [];
  }
}

/**
 * Keep a policy ID in this browser so the policy still shows where the
 * registry's history cannot be searched. Returns true if it was new.
 */
export function rememberPolicyId(id: string): boolean {
  const clean = id.toLowerCase();
  const known = rememberedIds();
  if (!/^0x[0-9a-f]{64}$/.test(clean) || known.includes(clean)) return false;
  try {
    localStorage.setItem(`${REMEMBERED_KEY}.${REGISTRY_CHAIN_ID}`, JSON.stringify([...known, clean].slice(-200)));
  } catch {
    return false;
  }
  return true;
}

/**
 * What the log search has found so far. Kept for the life of the page so the
 * periodic refresh only asks for blocks it has not seen; a real RPC is asked
 * for the registry's whole history once, not every 30 seconds.
 */
const scan: { ids: Set<string>; next: bigint | null; note: string | null } = {
  ids: new Set(),
  next: DEPLOY_BLOCK ?? (REGISTRY_CHAIN_ID === LOCAL_CHAIN_ID ? 0n : null),
  note: null,
};

async function discoverIds(
  client: PublicClient,
  head: bigint
): Promise<{ ids: `0x${string}`[]; note: string | null }> {
  if (scan.next === null) {
    scan.note =
      "Only policies in this app's catalog, and ones this browser has created or opened, are listed. Set VITE_POLICY_REGISTRY_DEPLOY_BLOCK to find every policy the registry holds.";
  } else if ((head - scan.next) / LOG_CHUNK > MAX_LOG_CHUNKS) {
    scan.note = "The registry's history is too long to search from this browser, so only catalog policies are listed.";
  } else {
    try {
      while (scan.next <= head) {
        const start: bigint = scan.next;
        const end = start + LOG_CHUNK - 1n > head ? head : start + LOG_CHUNK - 1n;
        const logs = await client.getLogs({
          address: POLICY_REGISTRY_ADDRESS!,
          event: POLICY_CREATED,
          fromBlock: start,
          toBlock: end,
        });
        for (const log of logs) if (log.args.policyId) scan.ids.add(log.args.policyId.toLowerCase());
        scan.next = end + 1n;
      }
      scan.note = null;
    } catch {
      scan.note = "The network would not return the registry's history, so some policies may be missing from this list.";
    }
  }
  const ids = new Set(scan.ids);

  // The catalog, and IDs this browser has created or opened, are a second
  // source: those policies show even when the log search is unavailable.
  const catalog = [...new Set([...POLICIES.map((p) => p.id.toLowerCase()), ...rememberedIds()])].filter(
    (id) => !ids.has(id)
  );
  const exists = await Promise.all(
    catalog.map((id) =>
      client
        .readContract({ ...registry(), functionName: "policyExists", args: [id as `0x${string}`] })
        .catch(() => false)
    )
  );
  catalog.forEach((id, i) => exists[i] && ids.add(id));

  return { ids: [...ids] as `0x${string}`[], note: scan.note };
}

/** Symbol and decimals from the token contract; null when it does not answer. */
export async function readToken(
  client: PublicClient | undefined,
  address: string
): Promise<TokenInfo | null> {
  if (!client || !isAddress(address) || address.toLowerCase() === ZERO_ADDRESS) return null;
  try {
    const [symbol, decimals] = await Promise.all([
      client.readContract({ address, abi: ERC20_ABI, functionName: "symbol" }),
      client.readContract({ address, abi: ERC20_ABI, functionName: "decimals" }),
    ]);
    if (decimals > 36 || symbol.length === 0 || symbol.length > 16) return null;
    return { symbol, decimals };
  } catch {
    return null;
  }
}

async function readPolicy(
  client: PublicClient,
  tokenClientFor: (chainId: number) => PublicClient | undefined,
  id: `0x${string}`
): Promise<PolicyRecord> {
  const [policy, frozen, configHash] = await Promise.all([
    client.readContract({ ...registry(), functionName: "getPolicy", args: [id] }),
    client.readContract({ ...registry(), functionName: "policyFrozen", args: [id] }),
    client.readContract({ ...registry(), functionName: "configHash", args: [id] }),
  ]);

  let listCount: number | null = null;
  let fingerprint: `0x${string}` | null = null;
  const recentLists: PublishedList[] = [];
  if (ORACLE_ADDRESS) {
    const [count, print] = await Promise.all([
      client.readContract({ ...oracle(), functionName: "getSetCount", args: [id] }),
      client.readContract({ ...oracle(), functionName: "policyConfigHash", args: [id] }),
    ]);
    listCount = Number(count);
    fingerprint = print;
    const indexes = Array.from({ length: Math.min(listCount, RECENT_LISTS) }, (_, i) => listCount! - 1 - i);
    const entries = await Promise.all(
      indexes.map((index) =>
        client.readContract({ ...oracle(), functionName: "getSetEntry", args: [id, BigInt(index)] })
      )
    );
    entries.forEach((entry, i) =>
      recentLists.push({ index: indexes[i], entry: entry as unknown as OnChainSetEntry })
    );
  }

  const token = await readToken(tokenClientFor(Number(policy.chainId)), policy.tokenAddress);
  return { id, policy: policy as RegistryPolicy, frozen, configHash, fingerprint, listCount, recentLists, token };
}

export const REGISTRY_QUERY_KEY = ["policy-console", "registry"] as const;

/**
 * The registry's owner and every policy the console can find. One query for
 * the whole console: the list and each detail page read from the same data,
 * so a write refreshes everything at once.
 */
export function useRegistry() {
  const client = usePublicClient({ chainId: REGISTRY_CHAIN_ID });
  const mainnet = usePublicClient({ chainId: 1 });
  const sepolia = usePublicClient({ chainId: 11155111 });
  const local = usePublicClient({ chainId: LOCAL_CHAIN_ID });

  return useQuery<RegistryOverview>({
    queryKey: [...REGISTRY_QUERY_KEY, REGISTRY_CHAIN_ID, POLICY_REGISTRY_ADDRESS],
    enabled: POLICY_REGISTRY_ADDRESS !== null && client !== undefined,
    refetchInterval: 30_000,
    queryFn: async () => {
      const c = client as PublicClient;
      const tokenClientFor = (chainId: number) =>
        ({ 1: mainnet, 11155111: sepolia, [LOCAL_CHAIN_ID]: local })[chainId] as PublicClient | undefined;
      const [owner, blockNumber] = await Promise.all([
        c.readContract({ ...registry(), functionName: "owner" }),
        c.getBlockNumber(),
      ]);
      const { ids, note } = await discoverIds(c, blockNumber);
      const policies = await Promise.all(ids.map((id) => readPolicy(c, tokenClientFor, id)));
      // Newest rule first: later start blocks sort to the top.
      policies.sort((a, b) => Number(b.policy.startBlock - a.policy.startBlock) || a.id.localeCompare(b.id));
      return { owner, blockNumber, policies, discoveryNote: note };
    },
  });
}

/** Who is connected, and whether they may change the registry. */
export function useOwnership(owner: string | undefined) {
  const { address, isConnected, chainId } = useAccount();
  const isOwner = Boolean(owner && address && owner.toLowerCase() === address.toLowerCase());
  return {
    address,
    isConnected,
    isOwner,
    /** The wallet is on another network than the registry. */
    wrongChain: isConnected && chainId !== REGISTRY_CHAIN_ID,
  };
}

export type RegistryWrite =
  | { functionName: "createPolicy"; args: readonly [`0x${string}`, RegistryPolicy] }
  | { functionName: "updatePolicy"; args: readonly [`0x${string}`, RegistryPolicy] }
  | { functionName: "deactivatePolicy"; args: readonly [`0x${string}`] };

function describeFailure(error: unknown): string {
  if (error instanceof BaseError) {
    if (error.walk((e) => e instanceof UserRejectedRequestError)) {
      return "You declined the request in your wallet. Nothing was changed.";
    }
    const revert = error.walk((e) => e instanceof ContractFunctionRevertedError);
    if (revert instanceof ContractFunctionRevertedError) {
      return explainRevert(revert.data?.errorName, `The registry refused the change: ${revert.shortMessage}`);
    }
    return error.shortMessage;
  }
  return error instanceof Error ? error.message : "Something went wrong.";
}

export type WriteState =
  | { phase: "idle" }
  | { phase: "checking" }
  | { phase: "wallet" }
  | { phase: "confirming"; hash: `0x${string}` }
  | { phase: "done"; hash: `0x${string}` }
  | { phase: "failed"; message: string };

/**
 * Send one registry transaction: simulate, ask the wallet, wait for the
 * receipt, then refresh every console query.
 */
export function useRegistryWrite() {
  const client = usePublicClient({ chainId: REGISTRY_CHAIN_ID });
  const { address } = useAccount();
  const { writeContractAsync } = useWriteContract();
  const queryClient = useQueryClient();
  const [state, setState] = useState<WriteState>({ phase: "idle" });

  const send = useCallback(
    async (write: RegistryWrite): Promise<boolean> => {
      if (!client || !address || !POLICY_REGISTRY_ADDRESS) {
        setState({ phase: "failed", message: "Connect the owner's wallet on the registry's network first." });
        return false;
      }
      try {
        setState({ phase: "checking" });
        // Simulated first, so a refusal reads as a sentence and the wallet is
        // never asked to sign something the registry would reject.
        await client.simulateContract({
          ...registry(),
          ...write,
          account: address,
        } as Parameters<typeof client.simulateContract>[0]);
        setState({ phase: "wallet" });
        const hash = await writeContractAsync({
          ...registry(),
          ...write,
          chainId: REGISTRY_CHAIN_ID,
        } as Parameters<typeof writeContractAsync>[0]);
        setState({ phase: "confirming", hash });
        const receipt = await client.waitForTransactionReceipt({ hash });
        if (receipt.status !== "success") {
          setState({ phase: "failed", message: "The transaction was included but reverted. Nothing was changed." });
          return false;
        }
        if (write.functionName === "createPolicy") rememberPolicyId(write.args[0]);
        await queryClient.invalidateQueries({ queryKey: REGISTRY_QUERY_KEY });
        setState({ phase: "done", hash });
        return true;
      } catch (error) {
        setState({ phase: "failed", message: describeFailure(error) });
        return false;
      }
    },
    [client, address, writeContractAsync, queryClient]
  );

  const reset = useCallback(() => setState({ phase: "idle" }), []);
  return { state, send, reset, busy: ["checking", "wallet", "confirming"].includes(state.phase) };
}

/** Network fee for a write, in ETH, or null when it cannot be estimated. */
export function useFeeEstimate(write: RegistryWrite | null, account: string | undefined) {
  const client = usePublicClient({ chainId: REGISTRY_CHAIN_ID });
  return useQuery<bigint | null>({
    queryKey: [
      "policy-console",
      "fee",
      account,
      JSON.stringify(write, (_, v) => (typeof v === "bigint" ? v.toString() : v)),
    ],
    enabled: Boolean(client && write && account && POLICY_REGISTRY_ADDRESS),
    retry: false,
    queryFn: async () => {
      try {
        const [gas, price] = await Promise.all([
          client!.estimateContractGas({
            ...registry(),
            ...write!,
            account: account as `0x${string}`,
          } as Parameters<NonNullable<typeof client>["estimateContractGas"]>[0]),
          client!.getGasPrice(),
        ]);
        return gas * price;
      } catch {
        return null;
      }
    },
  });
}

/** Current head of the registry's chain, for the default start block. */
export function useRegistryHead() {
  const client = usePublicClient({ chainId: REGISTRY_CHAIN_ID });
  return useQuery<bigint>({
    queryKey: ["policy-console", "head", REGISTRY_CHAIN_ID],
    enabled: Boolean(client),
    refetchInterval: 12_000,
    queryFn: () => client!.getBlockNumber(),
  });
}

/** Token symbol and decimals for the form, read from the policy's own chain. */
export function useTokenInfo(chainId: number, address: string) {
  const client = usePublicClient({ chainId });
  const valid = isAddress(address) && address.toLowerCase() !== ZERO_ADDRESS;
  return useQuery<TokenInfo | null>({
    queryKey: ["policy-console", "token", chainId, address.toLowerCase()],
    enabled: valid,
    staleTime: 5 * 60_000,
    queryFn: () => readToken(client as PublicClient | undefined, address),
  });
}
