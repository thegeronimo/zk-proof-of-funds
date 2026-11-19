// Test helpers (Node only). Not imported by any shipped module.
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { privateKeyToAccount } from "viem/accounts";
import { fromHex } from "./bytes";
import { viemTypedDataFor } from "./request";
import type { Hex, ProofRequest } from "./types";

const ROOT = resolve(__dirname, "../..");

export function fixturePath(name: string, file: string): string {
  return resolve(ROOT, "public/fixtures", name, file);
}

export interface Expected {
  address: Hex;
  depth: number;
  digest: Hex;
  eligible: number;
  entries: number;
  leafIndex: number;
  publicInputs: Hex;
  root: Hex;
  siblings: Hex[];
  streak: number;
  typedData: unknown;
}

export function loadFixture(name = "small") {
  const request = JSON.parse(readFileSync(fixturePath(name, "request.json"), "utf8")) as ProofRequest;
  const snapshot = new Uint8Array(readFileSync(fixturePath(name, "snapshot.bin")));
  const devKey = readFileSync(fixturePath(name, "dev-key.hex"), "utf8").trim() as Hex;
  const expected = JSON.parse(readFileSync(fixturePath(name, "expected.json"), "utf8")) as Expected;
  return { request, snapshot, devKey: (devKey.startsWith("0x") ? devKey : `0x${devKey}`) as Hex, expected };
}

export function loadVk(): Uint8Array {
  return new Uint8Array(readFileSync(resolve(ROOT, "src/circuit/vk.bin")));
}

export async function signWith(privateKey: Hex, request: ProofRequest): Promise<Hex> {
  return privateKeyToAccount(privateKey).signTypedData(viemTypedDataFor(request));
}

const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;

/** The same signature with s -> n - s and the recovery byte flipped (a valid high-s twin). */
export function highSTwin(sig: Hex): Hex {
  const b = fromHex(sig);
  const s = BigInt(`0x${Buffer.from(b.subarray(32, 64)).toString("hex")}`);
  const hi = N - s;
  const out = Uint8Array.from(b);
  out.set(Buffer.from(hi.toString(16).padStart(64, "0"), "hex"), 32);
  const v = b[64] as number;
  out[64] = v === 27 ? 28 : v === 28 ? 27 : v ^ 1;
  return `0x${Buffer.from(out).toString("hex")}` as Hex;
}

export function isHighS(sig: Hex): boolean {
  const b = fromHex(sig);
  return BigInt(`0x${Buffer.from(b.subarray(32, 64)).toString("hex")}`) > N >> 1n;
}
