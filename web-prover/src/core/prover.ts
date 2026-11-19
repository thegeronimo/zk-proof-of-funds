// Thin wrapper over noir_js (witness) and bb.js (UltraHonk prove/verify).
// Importable outside a worker: nothing here touches the DOM.
//
// Proof settings are exactly what `bb prove -s ultra_honk` uses with no extra
// flags: poseidon2 oracle hash, zero-knowledge ON. `disableZk` is never true.
import { Barretenberg, type BackendOptions } from "@aztec/bb.js";
import { Noir, type CompiledCircuit } from "@noir-lang/noir_js";
import circuitJson from "../circuit/zkpof_membership.json";
import { base64Decode, concat, gunzip } from "./bytes";
import type { CircuitInputs } from "./inputs";

/** Size of a zero-knowledge UltraHonk proof for this circuit (non-ZK is 14,624). */
export const ZK_PROOF_BYTES = 16256;
export const PUBLIC_INPUTS_BYTES = 160;

const SETTINGS = {
  ipaAccumulation: false,
  oracleHashType: "poseidon2",
  disableZk: false,
  optimizedSolidityVerifier: false,
} as const;

export interface ProvingBackendOptions {
  /** Verification key bytes (src/circuit/vk.bin). */
  vk: Uint8Array;
  threads: number;
  /** Passed to bb.js. Leave `backend` unset in browsers; tests pin it. */
  bb?: Omit<BackendOptions, "threads">;
}

function frs(bytes: Uint8Array): Uint8Array[] {
  if (bytes.length % 32 !== 0) throw new Error("proof/public inputs are not a whole number of field elements");
  const out: Uint8Array[] = [];
  for (let i = 0; i < bytes.length; i += 32) out.push(bytes.slice(i, i + 32));
  return out;
}

export class ProvingBackend {
  readonly threads: number;
  private constructor(
    private readonly api: Barretenberg,
    private readonly noir: Noir,
    private readonly bytecode: Uint8Array,
    private readonly vk: Uint8Array,
    threads: number,
  ) {
    this.threads = threads;
  }

  static async create(opts: ProvingBackendOptions): Promise<ProvingBackend> {
    const bytecode = await gunzip(base64Decode((circuitJson as { bytecode: string }).bytecode));
    const api = await Barretenberg.new({ ...opts.bb, threads: opts.threads });
    try {
      // Loads the CRS for this circuit's size (downloaded and cached by bb.js).
      await api.acirInitSRS(bytecode, false, true);
    } catch (e) {
      await api.destroy();
      throw e;
    }
    const noir = new Noir(circuitJson as unknown as CompiledCircuit);
    return new ProvingBackend(api, noir, bytecode, opts.vk, opts.threads);
  }

  /** Solve the circuit. Throws if the inputs do not satisfy it. Returns the uncompressed witness. */
  async execute(inputs: CircuitInputs): Promise<Uint8Array> {
    const { witness } = await this.noir.execute(inputs as never);
    return gunzip(witness); // noir_js returns the gzip-compressed witness stack
  }

  /** Zero-knowledge UltraHonk proof. `proof` excludes the public inputs, as in `bb prove`. */
  async prove(witness: Uint8Array): Promise<{ proof: Uint8Array; publicInputs: Uint8Array }> {
    const r = await this.api.circuitProve({
      witness,
      circuit: { name: "zkpof_membership", bytecode: this.bytecode, verificationKey: this.vk },
      settings: { ...SETTINGS },
    });
    return { proof: concat(...r.proof), publicInputs: concat(...r.publicInputs) };
  }

  /** Verify against the committed verification key. */
  async verify(proof: Uint8Array, publicInputs: Uint8Array, vk: Uint8Array = this.vk): Promise<boolean> {
    if (proof.length !== ZK_PROOF_BYTES) return false; // also rejects the non-ZK flavour
    if (publicInputs.length !== PUBLIC_INPUTS_BYTES) return false;
    try {
      const r = await this.api.circuitVerify({
        verificationKey: vk,
        publicInputs: frs(publicInputs),
        proof: frs(proof),
        settings: { ...SETTINGS },
      });
      return r.verified;
    } catch {
      return false; // a malformed proof is a failed verification, not a crash
    }
  }

  /** Derive the verification key from the circuit itself (test cross-check). */
  async deriveVk(): Promise<Uint8Array> {
    const r = await this.api.circuitComputeVk({
      circuit: { name: "zkpof_membership", bytecode: this.bytecode },
      settings: { ...SETTINGS },
    });
    return r.bytes;
  }

  async destroy(): Promise<void> {
    await this.api.destroy();
  }
}
