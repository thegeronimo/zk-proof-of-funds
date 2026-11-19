// Mock link, core, published-root reader and wallet, selected by `?mock=<scenario>`.
// Everything here is fake: no proof is real and nothing is verified.

import type {
  Hex,
  ListStatus,
  Membership,
  ProofBundle,
  ProofRequest,
  ProverCore,
  ProveOptions,
  PublishedRoot,
  WalletConnector,
} from "../core/types";
import { NotEligibleError } from "../core/types";

export const MOCK_SCENARIOS = ["ok", "not-eligible", "small-group", "root-mismatch", "expired", "slow"] as const;
export type MockScenario = (typeof MOCK_SCENARIOS)[number];

export function parseScenario(search: string): MockScenario | null {
  const v = new URLSearchParams(search).get("mock");
  if (v === null) return null;
  return (MOCK_SCENARIOS as readonly string[]).includes(v) ? (v as MockScenario) : "ok";
}

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));
const hex = (byte: string, n: number) => ("0x" + byte.repeat(n)) as Hex;

const ROOT = hex("ab", 32);
const WRONG_ROOT = hex("4b", 32);
/** The mock link's oracle and chain, so mock mode's own allowlist is consistent with it. */
export const MOCK_ALLOWED_ORACLE = { chainId: 1, oracle: hex("0f", 20) };
const MOCK_ADDRESS = "0x71c4a1b2c3d4e5f60718293a4b5c6d7e8f909a3e" as Hex;

export function mockLink(scenario: MockScenario, nowSeconds = Math.floor(Date.now() / 1000)) {
  const request: ProofRequest = {
    schemaVersion: 1,
    chainId: 1,
    oracle: hex("0f", 20),
    relyingParty: "Example Bank",
    account: hex("01", 32),
    action: "card-tier:gold",
    policyId: hex("02", 32),
    epoch: 42,
    solventSetRoot: ROOT,
    minStreak: 3,
    challenge: ("0xc0ffee12" + "34".repeat(28)) as Hex,
    expiry: scenario === "expired" ? nowSeconds - 60 : nowSeconds + 10 * 60,
  };
  return {
    request,
    snapshotUrl: "https://lists.example.invalid/snapshot.json",
    returnUrl: "https://bank.example.invalid/proof-return",
    label: "10 ETH",
  };
}

export function mockTypedData(request: ProofRequest) {
  return {
    types: {
      EIP712Domain: [
        { name: "name", type: "string" },
        { name: "version", type: "string" },
        { name: "chainId", type: "uint256" },
        { name: "verifyingContract", type: "address" },
      ],
      ProofRequest: [
        { name: "schemaVersion", type: "uint32" },
        { name: "relyingParty", type: "string" },
        { name: "account", type: "bytes32" },
        { name: "action", type: "string" },
        { name: "policyId", type: "bytes32" },
        { name: "epoch", type: "uint64" },
        { name: "solventSetRoot", type: "bytes32" },
        { name: "minStreak", type: "uint32" },
        { name: "challenge", type: "bytes32" },
        { name: "expiry", type: "uint64" },
        { name: "notice", type: "string" },
      ],
    },
    primaryType: "ProofRequest",
    domain: {
      name: "ZkPofModeA",
      version: "1",
      chainId: String(request.chainId),
      verifyingContract: request.oracle,
    },
    message: {
      schemaVersion: request.schemaVersion,
      relyingParty: request.relyingParty,
      account: request.account,
      action: request.action,
      policyId: request.policyId,
      epoch: String(request.epoch),
      solventSetRoot: request.solventSetRoot,
      minStreak: request.minStreak,
      challenge: request.challenge,
      expiry: String(request.expiry),
      notice:
        "Signing proves you control a wallet in the published set. It does not move funds or approve any transaction.",
    },
  };
}

export async function mockReadPublishedRoot(scenario: MockScenario, request: ProofRequest): Promise<PublishedRoot> {
  await sleep(1800);
  return {
    chainId: request.chainId,
    root: scenario === "root-mismatch" ? WRONG_ROOT : request.solventSetRoot,
    epoch: request.epoch,
    memberCount: 300000,
    provenance: 2,
    revoked: false,
  };
}

export function createMockCore(scenario: MockScenario): ProverCore {
  return {
    async loadList(request) {
      await sleep(2500);
      const status: ListStatus = {
        root: request.solventSetRoot,
        entries: 300000,
        eligible: scenario === "small-group" ? 14 : 5200,
        bytes: 7 * 1024 * 1024,
        cached: false,
        ms: { fetch: 2000, parse: 300, tree: 200 },
      };
      return status;
    },
    async lookup(): Promise<Membership> {
      await sleep(400);
      if (scenario === "not-eligible") return { found: false, qualifies: false };
      return { found: true, streak: 4, qualifies: true };
    },
    async prove(request, _signature, options?: ProveOptions) {
      if (scenario === "not-eligible") throw new NotEligibleError("not a member");
      const stage = async (name: "locate" | "witness" | "prove" | "check", ms: number) => {
        options?.onStage?.(name, "start");
        await sleep(ms);
        options?.onStage?.(name, "done");
      };
      await stage("locate", 600);
      await stage("witness", 900);
      await stage("prove", scenario === "slow" ? 12000 : 3000);
      await stage("check", 900);
      const bundle: ProofBundle = {
        statementVersion: 1,
        challenge: request.challenge,
        proof: ("0x" + "9f".repeat(8000)) as Hex,
        publicInputs: ("0x" + "11".repeat(224)) as Hex,
      };
      return { bundle, timings: { locate: 600, witness: 900, prove: 3000, check: 900, threads: 1 } };
    },
    dispose() {},
  };
}

export function createMockWallet(): WalletConnector {
  return {
    id: "injected",
    async connect() {
      await sleep(500);
      return MOCK_ADDRESS;
    },
    async signRequest() {
      await sleep(700);
      return ("0x" + "5a".repeat(65)) as Hex;
    },
  };
}
