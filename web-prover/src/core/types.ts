// The contract between the proving core and the interface.
//
// Everything below the `ProverCore` boundary runs in a Web Worker. The
// interface never touches a public key, a Merkle path or a witness: it hands
// the worker a request, a wallet address and a signature, and gets back a
// proof bundle. The bundle type is the disclosure boundary and must never
// gain a field derived from the wallet.

/** `0x`-prefixed lowercase hex. */
export type Hex = `0x${string}`;

/** Mirrors `ProofRequest` in crates/modea-core/src/mode_a.rs (camelCase JSON). */
export interface ProofRequest {
  schemaVersion: number;
  chainId: number;
  /** SolventSetOracle address, 20 bytes. */
  oracle: Hex;
  relyingParty: string;
  /** Opaque 32-byte account identifier chosen by the relying party. */
  account: Hex;
  action: string;
  policyId: Hex;
  epoch: number;
  solventSetRoot: Hex;
  minStreak: number;
  challenge: Hex;
  /** Unix seconds. */
  expiry: number;
}

/** What the prover hands back. Same shape as `ProofBundle` in crates/modea-prover. */
export interface ProofBundle {
  statementVersion: 1;
  challenge: Hex;
  proof: Hex;
  publicInputs: Hex;
}

/** Result of downloading and checking the whole published list. */
export interface ListStatus {
  /** Root recomputed from the downloaded entries. Equals the request's root, or loading throws. */
  root: Hex;
  entries: number;
  /** Entries whose streak meets the request's minimum: the group a proof hides in. */
  eligible: number;
  bytes: number;
  /** True if the list came from the browser cache instead of the network. */
  cached: boolean;
  ms: { fetch: number; parse: number; tree: number };
}

export interface Membership {
  found: boolean;
  /** Consecutive checks this address has qualified at. Only when found. */
  streak?: number;
  /** True when found and streak >= the request's minimum. */
  qualifies: boolean;
}

export type ProveStage = "locate" | "witness" | "prove" | "check";

export interface ProveTimings {
  locate: number;
  witness: number;
  prove: number;
  check: number;
  /** Threads the proving backend actually used. */
  threads: number;
}

export interface ProveOptions {
  /** Force a thread count. Omit to use every core when the page is cross-origin isolated, else 1. */
  threads?: number;
  onStage?: (stage: ProveStage, state: "start" | "done") => void;
}

/** Thrown by `loadList` when the entries do not hash to the request's root, or the file is for another policy or epoch. */
export class ListMismatchError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ListMismatchError";
  }
}

/** Thrown by `prove` when the signature's signer is not a qualifying member. */
export class NotEligibleError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "NotEligibleError";
  }
}

export interface ProverCore {
  /**
   * Download (or load from cache) the whole-set snapshot at `snapshotUrl`,
   * validate its structure, recompute its root and compare it with the
   * request. The URL must not depend on the customer in any way.
   */
  loadList(request: ProofRequest, snapshotUrl: string): Promise<ListStatus>;

  /** Look an address up in the loaded list. Local only. */
  lookup(address: Hex): Promise<Membership>;

  /**
   * Prove the Mode A statement for `request`, given the wallet's 65-byte
   * EIP-712 signature (`r || s || v`). Recovers the signer, builds the path,
   * generates the witness, proves, and verifies the proof before returning.
   */
  prove(
    request: ProofRequest,
    signature: Hex,
    options?: ProveOptions,
  ): Promise<{ bundle: ProofBundle; timings: ProveTimings }>;

  /** Release the worker and its memory. */
  dispose(): void;
}

/** An entry of `SolventSetOracle`, as far as the prover needs it. */
export interface PublishedRoot {
  chainId: number;
  root: Hex;
  epoch: number;
  memberCount: number;
  /** 0 operator-asserted, 1 balances-proven, 2 range-scan-proven. */
  provenance: 0 | 1 | 2;
  revoked: boolean;
  /**
   * Where the entry was read: the oracle contract (the default when absent)
   * or a publisher-signed log. A signed list is always provenance 0.
   */
  source?: "contract" | "signed-log";
}

/** Minimal wallet surface the interface needs. Implemented for an injected (extension) wallet and for a development key. */
export interface WalletConnector {
  id: "injected" | "dev";
  /** Request accounts and return the selected address. */
  connect(): Promise<Hex>;
  /** `eth_signTypedData_v4` over the request's typed data. Returns 65 bytes. */
  signRequest(address: Hex, typedData: unknown): Promise<Hex>;
}
