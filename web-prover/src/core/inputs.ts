// Circuit input assembly. Names and shapes follow circuits/membership/src/main.nr
// and `ModeAWitness::to_prover_toml` in crates/modea-core/src/mode_a.rs.
import { fromHex, toHex } from "./bytes";
import { digestOf } from "./request";
import type { Signer } from "./signer";
import type { MemberPath } from "./snapshot";
import type { ProofRequest } from "./types";

export const MAX_DEPTH = 24;

export type CircuitInputs = Record<string, unknown>;

/** Eight big-endian u32 words of a 32-byte digest. */
function words(b: Uint8Array): number[] {
  const dv = new DataView(b.buffer, b.byteOffset, 32);
  return Array.from({ length: 8 }, (_, i) => dv.getUint32(4 * i, false));
}

/** Two 128-bit limbs `[hi, lo]` as hex Field strings. */
function limbs(b32: Uint8Array): [string, string] {
  return [toHex(b32.subarray(0, 16)), toHex(b32.subarray(16))];
}

export function buildCircuitInputs(request: ProofRequest, signer: Signer, path: MemberPath): CircuitInputs {
  if (path.siblings.length > MAX_DEPTH) throw new Error(`set is deeper than this prover supports (${MAX_DEPTH})`);
  const siblings: number[][] = [];
  for (let i = 0; i < MAX_DEPTH; i++) {
    const s = path.siblings[i];
    siblings.push(s ? words(s) : new Array<number>(8).fill(0));
  }
  return {
    pk_x: Array.from(signer.pkX),
    pk_y: Array.from(signer.pkY),
    signature: Array.from(signer.signature),
    streak: path.streak,
    leaf_index: path.leafIndex,
    depth: path.siblings.length,
    siblings,
    request_digest: limbs(fromHex(digestOf(request))),
    solvent_set_root: limbs(fromHex(request.solventSetRoot)),
    min_streak: request.minStreak,
  };
}

