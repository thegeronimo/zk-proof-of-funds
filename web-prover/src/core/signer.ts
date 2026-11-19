// Signer recovery. Mirrors `recover_signer` in crates/modea-core/src/mode_a.rs.
import { keccak256, recoverPublicKey } from "viem";
import { concat, fromHex, toHex } from "./bytes";
import type { Hex } from "./types";

const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const HALF_N = N >> 1n;

export interface Signer {
  pkX: Uint8Array;
  pkY: Uint8Array;
  /** r || s, s normalised low (what the circuit requires). */
  signature: Uint8Array;
  /** keccak256(pkX || pkY)[12..32]. */
  address: Uint8Array;
}

function big(b: Uint8Array): bigint {
  return BigInt(toHex(b));
}

function be32(v: bigint): Uint8Array {
  return fromHex(`0x${v.toString(16).padStart(64, "0")}`);
}

/**
 * Recover the signing public key from a 65-byte wallet signature
 * (`r || s || v`, v in {0, 1, 27, 28}) over `digest`, and normalise the
 * signature to low-s (flipping the recovery id), so the circuit accepts it.
 */
export async function recoverSigner(digest: Hex, sig65: Hex): Promise<Signer> {
  const sig = fromHex(sig65);
  if (sig.length !== 65) throw new Error("a signature must be 65 bytes (r || s || v)");
  let yParity: 0 | 1;
  switch (sig[64]) {
    case 0:
    case 27:
      yParity = 0;
      break;
    case 1:
    case 28:
      yParity = 1;
      break;
    default:
      throw new Error(`unsupported signature recovery byte ${sig[64]}`);
  }
  const r = big(sig.subarray(0, 32));
  let s = big(sig.subarray(32, 64));
  if (r === 0n || r >= N || s === 0n || s >= N) throw new Error("signature r/s out of range");
  if (s > HALF_N) {
    s = N - s;
    yParity = yParity === 0 ? 1 : 0;
  }
  let pub: Hex;
  try {
    pub = (await recoverPublicKey({
      hash: digest,
      signature: { r: toHex(be32(r)), s: toHex(be32(s)), yParity },
    })) as Hex;
  } catch {
    throw new Error("could not recover a public key from the signature");
  }
  const raw = fromHex(pub);
  if (raw.length !== 65 || raw[0] !== 4) throw new Error("unexpected public key encoding");
  const pkX = raw.slice(1, 33);
  const pkY = raw.slice(33, 65);
  const address = fromHex(keccak256(concat(pkX, pkY))).slice(12);
  return { pkX, pkY, signature: concat(be32(r), be32(s)), address };
}
