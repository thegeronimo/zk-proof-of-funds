/**
 * The policy console's logic, kept free of React and of network calls so it
 * can be checked on its own: amount parsing, the plain-words sentence, the
 * struct sent to `PolicyRegistry`, validation and the publisher export.
 *
 * Amounts are `bigint` end to end. A threshold is a uint256 on-chain and a
 * JavaScript number silently rounds anything above 2^53.
 */

import { getAddress, isAddress as viemIsAddress } from "viem";

/** `PolicyRegistry.Policy`, as viem encodes and decodes it. */
export interface RegistryPolicy {
  thresholdWei: bigint;
  tokenAddress: `0x${string}`;
  chainId: bigint;
  epochLengthBlocks: bigint;
  maxBlockAge: bigint;
  rootTTLBlocks: bigint;
  operator: `0x${string}`;
  scope: string;
  trustedMode: boolean;
  active: boolean;
  startBlock: bigint;
  version: number;
}

/** What the token contract reported about itself, when it could be read. */
export interface TokenInfo {
  symbol: string;
  decimals: number;
}

/** The form's raw text. Everything is a string until `parseDraft` accepts it. */
export interface PolicyDraft {
  asset: "eth" | "token";
  tokenAddress: string;
  /** Whole units when the decimals are known, base units otherwise. */
  minimum: string;
  chainId: number;
  everyBlocks: string;
  validBlocks: string;
  /** Empty means "the current block when the transaction is sent". */
  startBlock: string;
  publisher: string;
  backing: "proof" | "signature";
  scope: string;
  maxBlockAge: string;
  policyId: string;
  version: number;
}

export const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000" as const;

/** The registry rejects anything larger; the EVM serves 256 block hashes. */
export const MAX_BLOCK_AGE = 256n;

const UINT64_MAX = (1n << 64n) - 1n;
const UINT256_MAX = (1n << 256n) - 1n;

const CHAIN_NAMES: Record<number, string> = {
  1: "Ethereum mainnet",
  11155111: "Sepolia testnet",
  31337: "Local development chain",
};

/** Seconds per block, only where it is fixed by the protocol. */
const BLOCK_SECONDS: Record<number, number> = { 1: 12, 11155111: 12 };

export function chainName(chainId: number | bigint): string {
  return CHAIN_NAMES[Number(chainId)] ?? `chain ${chainId}`;
}

/**
 * A well-formed address. One written in mixed case carries a checksum in its
 * capital letters, and a wrong checksum means a mistyped character, so it is
 * rejected; all-lowercase or all-uppercase has no checksum to check.
 */
export function isAddress(value: string): value is `0x${string}` {
  return viemIsAddress(value.trim());
}

/** Why an address-shaped string was rejected, or null if it is not address-shaped. */
function checksumProblem(value: string): string | null {
  return /^0x[0-9a-fA-F]{40}$/.test(value) && !viemIsAddress(value)
    ? "This address has a typing mistake: its capital letters do not match its checksum. Paste it again."
    : null;
}

export function isPolicyId(value: string): value is `0x${string}` {
  return /^0x[0-9a-fA-F]{64}$/.test(value.trim());
}

export function shortAddress(address: string): string {
  return address.length > 12 ? `${address.slice(0, 6)}…${address.slice(-4)}` : address;
}

/** Digits grouped in threes, without passing through a float. */
export function groupDigits(value: bigint | number): string {
  return value.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ",");
}

/**
 * A whole-number field such as a block count. Accepts grouping commas and
 * spaces; rejects signs, decimals and anything else.
 */
export function parseWhole(text: string): bigint | null {
  const clean = text.replace(/[,\s_]/g, "");
  if (!/^\d+$/.test(clean)) return null;
  return BigInt(clean);
}

/**
 * A decimal amount in whole units to base units. Returns an error sentence
 * rather than rounding: "1.5" at 0 decimals is a mistake, not 1 or 2.
 */
export function parseAmount(text: string, decimals: number): { value: bigint } | { error: string } {
  const clean = text.replace(/[,\s_]/g, "");
  if (clean === "") return { error: "Enter an amount." };
  const match = /^(\d*)(?:\.(\d*))?$/.exec(clean);
  if (!match || (match[1] === "" && (match[2] ?? "") === "")) {
    return { error: "Use digits only, with a full stop for decimals." };
  }
  const whole = match[1] || "0";
  const fraction = match[2] ?? "";
  if (fraction.length > decimals) {
    return {
      error:
        decimals === 0
          ? "This asset has no decimal places."
          : `This asset has ${decimals} decimal places; that amount has ${fraction.length}.`,
    };
  }
  const value = BigInt(whole) * 10n ** BigInt(decimals) + BigInt(fraction.padEnd(decimals, "0") || "0");
  if (value > UINT256_MAX) return { error: "That amount is too large to store." };
  return { value };
}

/** Base units back to whole units, exact, trailing zeros dropped. */
export function formatAmount(value: bigint, decimals: number): string {
  if (decimals === 0) return groupDigits(value);
  const unit = 10n ** BigInt(decimals);
  const fraction = (value % unit).toString().padStart(decimals, "0").replace(/0+$/, "");
  return `${groupDigits(value / unit)}${fraction ? `.${fraction}` : ""}`;
}

/** "about 20 minutes", or null where the block time is not known. */
export function blocksAsDuration(blocks: bigint, chainId: number | bigint): string | null {
  const perBlock = BLOCK_SECONDS[Number(chainId)];
  if (!perBlock || blocks <= 0n) return null;
  const seconds = Number(blocks) * perBlock;
  const say = (n: number, unit: string) => {
    const rounded = Math.round(n);
    return `about ${groupDigits(rounded)} ${unit}${rounded === 1 ? "" : "s"}`;
  };
  if (seconds < 90) return say(seconds, "second");
  if (seconds < 90 * 60) return say(seconds / 60, "minute");
  if (seconds < 36 * 3600) return say(seconds / 3600, "hour");
  if (seconds < 14 * 86400) return say(seconds / 86400, "day");
  return say(seconds / (7 * 86400), "week");
}

/** "100 blocks, about 20 minutes" or just "100 blocks". */
export function blocksWithDuration(blocks: bigint, chainId: number | bigint): string {
  const count = `${groupDigits(blocks)} block${blocks === 1n ? "" : "s"}`;
  const duration = blocksAsDuration(blocks, chainId);
  return duration ? `${count}, ${duration}` : count;
}

/** How the asset of a policy is named and scaled. */
export interface AssetDisplay {
  /** "ETH", the token's symbol, or "base units" when nothing is known. */
  unit: string;
  /** Decimals used for display; 0 when the token could not be read. */
  decimals: number;
  /** False when amounts are being shown in base units for want of decimals. */
  known: boolean;
}

export function assetDisplay(tokenAddress: string, token: TokenInfo | null): AssetDisplay {
  if (tokenAddress.toLowerCase() === ZERO_ADDRESS) return { unit: "ETH", decimals: 18, known: true };
  if (token) return { unit: token.symbol, decimals: token.decimals, known: true };
  return { unit: "base units", decimals: 0, known: false };
}

/** "10,000 USDC" / "10 ETH" / "10,000,000,000 base units". */
export function formatThresholdOf(policy: RegistryPolicy, token: TokenInfo | null): string {
  const asset = assetDisplay(policy.tokenAddress, token);
  return `${formatAmount(policy.thresholdWei, asset.decimals)} ${asset.unit}`;
}

/** The short name a policy goes by in lists: "At least 10 ETH". */
export function policyTitle(policy: RegistryPolicy, token: TokenInfo | null): string {
  return `At least ${formatThresholdOf(policy, token)}`;
}

/** How a policy says its lists are backed. Declared, not enforced per list. */
export function backingPhrase(trustedMode: boolean): string {
  return trustedMode ? "vouched for by the publisher" : "meant to carry a zero-knowledge proof";
}

/** The one-sentence reading of a rule shown beside the form and on review. */
export function plainWords(policy: RegistryPolicy, token: TokenInfo | null): string {
  const every = blocksAsDuration(policy.epochLengthBlocks, policy.chainId);
  const schedule = every
    ? `checked ${every.replace("about ", "about every ")}`
    : `checked every ${groupDigits(policy.epochLengthBlocks)} blocks`;
  return `Wallets holding at least ${formatThresholdOf(policy, token)} on ${chainName(
    policy.chainId
  )}, ${schedule}, each list ${backingPhrase(policy.trustedMode)}.`;
}

/** A fresh random 32-byte policy ID. */
export function randomPolicyId(): `0x${string}` {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return `0x${Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("")}`;
}

/** The sentence to show under an address field that was rejected. */
export function addressProblem(value: string): string | null {
  const clean = value.trim();
  if (clean === "" || isAddress(clean)) return null;
  return checksumProblem(clean) ?? "An address is 0x followed by 40 characters.";
}

export function emptyDraft(chainId: number, publisher: string): PolicyDraft {
  return {
    asset: "eth",
    tokenAddress: "",
    minimum: "",
    chainId,
    everyBlocks: "100",
    validBlocks: "50,400",
    startBlock: "",
    publisher,
    backing: "proof",
    scope: "default",
    maxBlockAge: "256",
    policyId: randomPolicyId(),
    version: 1,
  };
}

/** Fill the form from a policy that already exists (edit, or new version). */
export function draftFromPolicy(
  policyId: string,
  policy: RegistryPolicy,
  token: TokenInfo | null
): PolicyDraft {
  const isEth = policy.tokenAddress.toLowerCase() === ZERO_ADDRESS;
  const asset = assetDisplay(policy.tokenAddress, token);
  return {
    asset: isEth ? "eth" : "token",
    tokenAddress: isEth ? "" : policy.tokenAddress,
    minimum: formatAmount(policy.thresholdWei, asset.decimals),
    chainId: Number(policy.chainId),
    everyBlocks: groupDigits(policy.epochLengthBlocks),
    validBlocks: groupDigits(policy.rootTTLBlocks),
    startBlock: policy.startBlock.toString(),
    publisher: policy.operator,
    backing: policy.trustedMode ? "signature" : "proof",
    scope: policy.scope,
    maxBlockAge: policy.maxBlockAge.toString(),
    policyId,
    version: policy.version,
  };
}

export type DraftField =
  | "tokenAddress"
  | "minimum"
  | "everyBlocks"
  | "validBlocks"
  | "startBlock"
  | "publisher"
  | "maxBlockAge"
  | "policyId";

export type DraftErrors = Partial<Record<DraftField, string>>;

export interface ParsedDraft {
  policyId: `0x${string}`;
  policy: RegistryPolicy;
  /** True when `startBlock` was left empty and stands for "the current block". */
  startAtCurrentBlock: boolean;
}

/**
 * Turn the form into the struct the registry stores, mirroring the registry's
 * own `_validate` so a mistake is caught before a wallet prompt. `token` is
 * what the token contract reported; without it a token amount is base units.
 * `currentBlock` fills an empty start block; `active` is carried through for
 * an edit, where the registry overwrites the whole struct.
 */
export function parseDraft(
  draft: PolicyDraft,
  token: TokenInfo | null,
  currentBlock: bigint | null,
  active = true
): { ok: ParsedDraft } | { errors: DraftErrors } {
  const errors: DraftErrors = {};

  let tokenAddress: `0x${string}` = ZERO_ADDRESS;
  if (draft.asset === "token") {
    const candidate = draft.tokenAddress.trim();
    if (!isAddress(candidate)) {
      errors.tokenAddress =
        checksumProblem(candidate) ?? "Enter the token's contract address: 0x followed by 40 characters.";
    } else if (candidate.toLowerCase() === ZERO_ADDRESS) errors.tokenAddress = "That is the empty address, not a token.";
    else tokenAddress = getAddress(candidate);
  }

  const decimals = draft.asset === "eth" ? 18 : token ? token.decimals : 0;
  let thresholdWei = 0n;
  const amount = parseAmount(draft.minimum, decimals);
  if ("error" in amount) errors.minimum = amount.error;
  else if (amount.value === 0n) errors.minimum = "A minimum of zero would list every wallet.";
  else thresholdWei = amount.value;

  const blocks = (field: DraftField, text: string, label: string, max = UINT64_MAX): bigint => {
    const value = parseWhole(text);
    if (value === null) errors[field] = `${label} must be a whole number of blocks.`;
    else if (value === 0n) errors[field] = `${label} must be at least 1 block.`;
    else if (value > max) errors[field] = `${label} can be at most ${groupDigits(max)} blocks.`;
    else return value;
    return 0n;
  };
  const epochLengthBlocks = blocks("everyBlocks", draft.everyBlocks, "The check interval");
  const rootTTLBlocks = blocks("validBlocks", draft.validBlocks, "The validity period");
  const maxBlockAge = blocks("maxBlockAge", draft.maxBlockAge, "The publishing deadline", MAX_BLOCK_AGE);

  const startAtCurrentBlock = draft.startBlock.trim() === "";
  let startBlock = currentBlock ?? 0n;
  if (!startAtCurrentBlock) {
    const value = parseWhole(draft.startBlock);
    if (value === null || value > UINT64_MAX) errors.startBlock = "Enter a block number, or leave this empty.";
    else startBlock = value;
  }

  let operator: `0x${string}` = ZERO_ADDRESS;
  const publisher = draft.publisher.trim();
  if (!isAddress(publisher)) {
    errors.publisher = checksumProblem(publisher) ?? "Enter the publisher's address: 0x followed by 40 characters.";
  } else if (publisher.toLowerCase() === ZERO_ADDRESS) errors.publisher = "The publisher cannot be the empty address.";
  else operator = getAddress(publisher);

  const policyId = draft.policyId.trim();
  if (!isPolicyId(policyId)) errors.policyId = "A policy ID is 0x followed by 64 characters.";

  if (Object.keys(errors).length > 0) return { errors };
  return {
    ok: {
      policyId: policyId as `0x${string}`,
      startAtCurrentBlock,
      policy: {
        thresholdWei,
        tokenAddress,
        chainId: BigInt(draft.chainId),
        epochLengthBlocks,
        maxBlockAge,
        rootTTLBlocks,
        operator,
        scope: draft.scope,
        trustedMode: draft.backing === "signature",
        active,
        startBlock,
        version: draft.version,
      },
    },
  };
}

/** Where a deployment's contracts live, for the publisher export. */
export interface Deployment {
  registryChainId: number;
  registry: string | null;
  oracle: string | null;
}

/**
 * The file handed to whoever runs the publisher. `catalog_entry` is one entry
 * of `config/policies.json`; `publisher_environment` names the variables the
 * agent reads its on-chain policy through. The threshold is a string because
 * a JSON number cannot hold a uint256.
 */
export function publisherSettings(
  policyId: string,
  policy: RegistryPolicy,
  token: TokenInfo | null,
  deployment: Deployment
): Record<string, unknown> {
  const isToken = policy.tokenAddress.toLowerCase() !== ZERO_ADDRESS;
  const steps: string[] = [];
  if (isToken) {
    steps.push(
      "Before the first list, the publisher address calls setBalanceSlot(policyId, slot) on the SolventSetOracle with the token's balanceOf storage slot. It cannot be changed afterwards."
    );
  }
  steps.push(
    "Optional, before the first list only: setScopeHash and setRequiresCompleteness on the SolventSetOracle, called by the publisher address."
  );
  return {
    policy_id: policyId,
    plain_words: plainWords(policy, token),
    catalog_entry: {
      id: policyId,
      description: `Prove >= ${formatThresholdOf(policy, token)} on ${chainName(policy.chainId)}`,
      threshold_wei: policy.thresholdWei.toString(),
      token_address: isToken ? policy.tokenAddress : null,
      chain_id: Number(policy.chainId),
      epoch_length_blocks: Number(policy.epochLengthBlocks),
      max_block_age: Number(policy.maxBlockAge),
      root_ttl_blocks: Number(policy.rootTTLBlocks),
      operator: policy.operator,
      scope: policy.scope,
      trusted_mode: policy.trustedMode,
      active: policy.active,
      start_block: policy.startBlock.toString(),
      version: policy.version,
    },
    publisher_environment: {
      ETH_RPC_URL: `<an RPC endpoint for ${chainName(deployment.registryChainId)}>`,
      POLICY_REGISTRY_ADDRESS: deployment.registry ?? "<not configured in this console>",
      SOLVENT_SET_ORACLE_ADDRESS: deployment.oracle ?? "<not configured in this console>",
    },
    before_the_first_list: steps,
  };
}

export type PolicyStatus = "live" | "unpublished" | "off";

export function policyStatus(active: boolean, listCount: number): PolicyStatus {
  if (!active) return "off";
  return listCount > 0 ? "live" : "unpublished";
}

/** "12 minutes ago" from a block distance, or "N blocks ago". */
export function blocksAgo(blocks: bigint, chainId: number | bigint): string {
  if (blocks <= 0n) return "just now";
  const duration = blocksAsDuration(blocks, chainId);
  return duration ? `${duration.replace("about ", "")} ago` : `${groupDigits(blocks)} blocks ago`;
}

/** Registry and oracle revert names as sentences. */
export function explainRevert(errorName: string | undefined, fallback: string): string {
  switch (errorName) {
    case "OwnableUnauthorizedAccount":
      return "This wallet is not the registry owner, so the registry refused the change.";
    case "PolicyAlreadyExists":
      return "A policy with this ID already exists. Go back and generate a new ID.";
    case "PolicyNotFound":
      return "The registry has no policy with this ID.";
    case "InvalidOperator":
      return "The publisher cannot be the empty address.";
    case "MaxBlockAgeTooHigh":
      return "The publishing deadline can be at most 256 blocks.";
    case "ZeroEpochLength":
      return "The check interval must be at least 1 block.";
    case "ZeroRootTTL":
      return "The validity period must be at least 1 block.";
    case "PolicyIsFrozen":
      return "This policy is locked. A locked policy that has been turned off cannot be turned back on.";
    case "SemanticsChangeRequiresVersionBump":
      return "This policy is locked, so only the publisher address can change. Create a new version instead.";
    default:
      return fallback;
  }
}
