// Public surface of the proving core. The interface imports only from here
// and from ./types.
import { WorkerProverCore } from "./client";
import { readPublishedRootImpl } from "./chain";
export { RootNotPublishedError } from "./chain";
import { readSignedRootImpl } from "./signedlog";
import { recoverSigner } from "./signer";
import { toHex } from "./bytes";
import { buildProverLinkImpl, digestOf as digestOfImpl, parseProverLinkImpl, typedDataFor as typedDataForImpl } from "./request";
import type { Hex, ProofRequest, ProverCore, PublishedRoot } from "./types";

export * from "./types";

/** What a prover link carries in its URL fragment. Nothing here reaches a server. */
export interface ProverLink {
  request: ProofRequest;
  /** Where to download the whole-set snapshot. */
  snapshotUrl: string;
  /** Where to send the customer back with the proof, if the relying party asked for that. */
  returnUrl?: string;
}

/**
 * Parse `#r=<base64url JSON ProofRequest>&list=<url>&return=<url>`.
 * Throws with a readable message if the fragment is missing or malformed.
 */
export function parseProverLink(hash: string): ProverLink {
  return parseProverLinkImpl(hash);
}

/** Build the fragment for a link (used by the demo relying party and tests). */
export function buildProverLink(link: ProverLink): string {
  return buildProverLinkImpl(link);
}

/** The `eth_signTypedData_v4` payload for a request. Must match `ProofRequest::typed_data_json` in Rust. */
export function typedDataFor(request: ProofRequest): unknown {
  return typedDataForImpl(request);
}

/** EIP-712 digest of a request. Must match `ProofRequest::digest` in Rust. */
export function digestOf(request: ProofRequest): Hex {
  return digestOfImpl(request);
}

/**
 * Read the root published for the request's policy and epoch from
 * `SolventSetOracle`, through an RPC endpoint that is neither the relying
 * party's nor the wallet's. Resolves with the entry; the caller compares it
 * with the request. Rejects if no entry exists for that epoch.
 */
/** The address whose key made `signature` over the request. Throws if the signature is not a plain 65-byte one. */
export async function signerAddressOf(request: ProofRequest, signature: Hex): Promise<Hex> {
  return toHex((await recoverSigner(digestOfImpl(request), signature)).address).toLowerCase() as Hex;
}

export function readPublishedRoot(rpcUrl: string, request: ProofRequest): Promise<PublishedRoot> {
  return readPublishedRootImpl(rpcUrl, request);
}

/**
 * The same answer from a publisher-signed log: fetch the log at `logUrl`,
 * check every entry against the publisher's address, and return the list for
 * the request's policy and period. `logUrl` and `publisher` come from this
 * build's configuration, never from the link.
 */
export function readSignedRoot(logUrl: string, publisher: Hex, request: ProofRequest): Promise<PublishedRoot> {
  return readSignedRootImpl(logUrl, publisher, request);
}

/** Start the proving worker. */
export function createProverCore(): ProverCore {
  return new WorkerProverCore();
}

// Also useful to the interface and tests (not part of the contract).
export { publicInputsOf } from "./request";
