// The prover's logic, independent of Worker plumbing so Node tests can drive
// it. One session holds one loaded snapshot and (lazily) one proving backend.
import { bytesEqual, toHex } from "./bytes";
import { listCacheKey, type ListStore } from "./cache";
import { buildCircuitInputs } from "./inputs";
import { ProvingBackend, PUBLIC_INPUTS_BYTES, ZK_PROOF_BYTES } from "./prover";
import { digestOf, publicInputsBytes } from "./request";
import { recoverSigner } from "./signer";
import { Snapshot, SnapshotFormatError } from "./snapshot";
import {
  ListMismatchError,
  NotEligibleError,
  type Hex,
  type ListStatus,
  type Membership,
  type ProofBundle,
  type ProofRequest,
  type ProveOptions,
  type ProveTimings,
} from "./types";
import type { BackendOptions } from "@aztec/bb.js";

export interface SessionOptions {
  /** Where the whole-set snapshot is cached between visits. Omit for no caching. */
  store?: ListStore;
  /** Loads the verification key bytes (src/circuit/vk.bin). */
  loadVk: () => Promise<Uint8Array>;
  /** Extra bb.js options (tests pin the backend). */
  bb?: Omit<BackendOptions, "threads">;
}

const now = () => performance.now();

/** Hard cap on a list download: the 84-byte header plus 2^24 entries of 24 bytes. */
export const MAX_LIST_BYTES = 84 + 24 * 2 ** 24;

/** Read a response body, refusing more than `MAX_LIST_BYTES` (checked while streaming, not after). */
async function readCapped(res: Response): Promise<Uint8Array> {
  const declared = Number(res.headers.get("content-length"));
  if (Number.isFinite(declared) && declared > MAX_LIST_BYTES) {
    await res.body?.cancel().catch(() => undefined);
    throw new Error(`the list is too large (${declared} bytes declared, the limit is ${MAX_LIST_BYTES})`);
  }
  if (!res.body) {
    const all = new Uint8Array(await res.arrayBuffer());
    if (all.length > MAX_LIST_BYTES) throw new Error(`the list is too large (the limit is ${MAX_LIST_BYTES} bytes)`);
    return all;
  }
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > MAX_LIST_BYTES) {
      await reader.cancel().catch(() => undefined);
      throw new Error(`the list is too large (more than ${MAX_LIST_BYTES} bytes)`);
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let o = 0;
  for (const c of chunks) {
    out.set(c, o);
    o += c.length;
  }
  return out;
}

/**
 * Threads: explicit option, else every core when cross-origin isolated
 * (SharedArrayBuffer), else 1. Without cross-origin isolation bb.js cannot
 * share memory between threads and silently runs on one, so an explicit
 * request is clamped to 1 there to keep `timings.threads` honest.
 * (`crossOriginIsolated` is undefined in Node, where threads work.)
 */
export function resolveThreads(requested?: number): number {
  const g = globalThis as { crossOriginIsolated?: boolean; navigator?: { hardwareConcurrency?: number } };
  if (g.crossOriginIsolated === false) return 1;
  if (requested !== undefined) return Math.max(1, Math.floor(requested));
  return g.crossOriginIsolated === true ? Math.max(1, g.navigator?.hardwareConcurrency ?? 1) : 1;
}

export class ProverSession {
  private snapshot?: Snapshot;
  private loadedFor?: ProofRequest;
  private backend?: ProvingBackend;

  constructor(private readonly opts: SessionOptions) {}

  async loadList(request: ProofRequest, snapshotUrl: string): Promise<ListStatus> {
    const key = listCacheKey(request);
    const store = this.opts.store;

    // 1. Cache (only trusted after the same checks as a download).
    if (store) {
      let cached: Uint8Array | undefined;
      try {
        cached = await store.get(key);
      } catch {
        cached = undefined;
      }
      if (cached) {
        try {
          return await this.verifyAndAdopt(request, cached, true, 0);
        } catch (e) {
          if (!(e instanceof ListMismatchError)) throw e;
          await store.delete(key).catch(() => undefined); // stale or corrupt: fall through to the network
        }
      }
    }

    // 2. Network: the whole file, with nothing that depends on the user.
    const t0 = now();
    let res: Response;
    try {
      res = await fetch(snapshotUrl, { credentials: "omit", cache: "no-store", referrerPolicy: "no-referrer" });
    } catch (e) {
      throw new Error(`could not download the list: ${(e as Error).message}`);
    }
    if (!res.ok) throw new Error(`could not download the list: HTTP ${res.status}`);
    const bytes = await readCapped(res);
    const fetchMs = now() - t0;

    const status = await this.verifyAndAdopt(request, bytes, false, fetchMs);
    if (store) await store.put(key, bytes).catch(() => undefined); // only verified bytes are stored
    return status;
  }

  private async verifyAndAdopt(
    request: ProofRequest,
    bytes: Uint8Array,
    cached: boolean,
    fetchMs: number,
  ): Promise<ListStatus> {
    const t1 = now();
    let snap: Snapshot;
    try {
      snap = Snapshot.parse(bytes);
    } catch (e) {
      if (e instanceof SnapshotFormatError) throw new ListMismatchError(`the list file is malformed: ${e.message}`);
      throw e;
    }
    const parseMs = now() - t1;
    if (snap.policyId !== request.policyId) throw new ListMismatchError("the list is for a different policy");
    if (snap.epoch !== request.epoch) {
      throw new ListMismatchError(`the list is for epoch ${snap.epoch}, the request wants ${request.epoch}`);
    }
    const t2 = now();
    const r = snap.rootAndPath(undefined, request.minStreak);
    const treeMs = now() - t2;
    if (r.root !== request.solventSetRoot) {
      throw new ListMismatchError("the list does not hash to the request's set root (wrong or corrupted list)");
    }
    this.snapshot = snap;
    this.loadedFor = request;
    return {
      root: r.root,
      entries: snap.length,
      eligible: r.eligible,
      bytes: bytes.length,
      cached,
      ms: { fetch: fetchMs, parse: parseMs, tree: treeMs },
    };
  }

  async lookup(address: Hex): Promise<Membership> {
    if (!this.snapshot || !this.loadedFor) throw new Error("no list loaded");
    const i = this.snapshot.indexOf(address);
    if (i === undefined) return { found: false, qualifies: false };
    const streak = this.snapshot.entry(i).streak;
    return { found: true, streak, qualifies: streak >= this.loadedFor.minStreak };
  }

  async prove(
    request: ProofRequest,
    signature: Hex,
    options: ProveOptions = {},
  ): Promise<{ bundle: ProofBundle; timings: ProveTimings }> {
    const { snapshot, loadedFor } = this;
    if (!snapshot || !loadedFor) throw new Error("no list loaded");
    if (
      loadedFor.policyId !== request.policyId ||
      loadedFor.epoch !== request.epoch ||
      loadedFor.solventSetRoot !== request.solventSetRoot ||
      loadedFor.minStreak !== request.minStreak
    ) {
      throw new Error("the loaded list was checked against a different request");
    }
    const stage = options.onStage ?? (() => undefined);
    const threads = resolveThreads(options.threads);

    // locate: recover the signer, find the address, build the path (one pass).
    stage("locate", "start");
    let t = now();
    const digest = digestOf(request);
    const signer = await recoverSigner(digest, signature);
    const found = snapshot.rootAndPath(signer.address, request.minStreak);
    if (found.root !== request.solventSetRoot) {
      throw new ListMismatchError("the list does not hash to the request's set root (wrong or corrupted list)");
    }
    if (!found.member) throw new NotEligibleError("the wallet that signed is not in this list, so no proof can be made");
    if (found.member.streak < request.minStreak) {
      throw new NotEligibleError(
        `this wallet has been in the list for ${found.member.streak} epoch(s); the request needs ${request.minStreak}`,
      );
    }
    const inputs = buildCircuitInputs(request, signer, found.member);
    const locate = now() - t;
    stage("locate", "done");

    const backend = await this.ensureBackend(threads);

    // witness
    stage("witness", "start");
    t = now();
    const witness = await backend.execute(inputs);
    const witnessMs = now() - t;
    stage("witness", "done");

    // prove
    stage("prove", "start");
    t = now();
    const { proof, publicInputs } = await backend.prove(witness);
    const proveMs = now() - t;
    stage("prove", "done");

    // check: never hand out a proof the relying party would reject.
    stage("check", "start");
    t = now();
    const expected = publicInputsBytes(request);
    if (publicInputs.length !== PUBLIC_INPUTS_BYTES || !bytesEqual(publicInputs, expected)) {
      throw new Error("internal error: the proof's public inputs do not match the request");
    }
    if (proof.length !== ZK_PROOF_BYTES) throw new Error(`internal error: unexpected proof size ${proof.length}`);
    // Verified against the request-derived inputs, not the prover's own claim.
    if (!(await backend.verify(proof, expected))) throw new Error("internal error: the generated proof does not verify");
    const checkMs = now() - t;
    stage("check", "done");

    return {
      bundle: {
        statementVersion: 1,
        challenge: request.challenge,
        proof: toHex(proof),
        publicInputs: toHex(expected),
      },
      timings: { locate, witness: witnessMs, prove: proveMs, check: checkMs, threads: backend.threads },
    };
  }

  private pending?: { threads: number; promise: Promise<ProvingBackend> };

  private async ensureBackend(threads: number): Promise<ProvingBackend> {
    if (this.backend && this.backend.threads === threads) return this.backend;
    // A warm-up may already be starting the same backend: wait for it
    // instead of starting a second one.
    if (this.pending && this.pending.threads === threads) return this.pending.promise;
    if (this.pending) {
      try {
        await this.pending.promise;
      } catch {
        // A failed warm-up is retried below.
      }
    }
    if (this.backend && this.backend.threads === threads) return this.backend;
    if (this.backend) {
      await this.backend.destroy();
      this.backend = undefined;
    }
    const promise = (async () => {
      const vk = await this.opts.loadVk();
      const backend = await ProvingBackend.create({ vk, threads, bb: this.opts.bb });
      this.backend = backend;
      return backend;
    })();
    this.pending = { threads, promise };
    try {
      return await promise;
    } finally {
      if (this.pending?.promise === promise) this.pending = undefined;
    }
  }

  /**
   * Start the proving backend ahead of time (WASM start-up and the one-off
   * reference-string download). Called while the customer is still reading
   * the request, so the first proof does not pay for it. Uses nothing that
   * depends on the customer.
   */
  async warm(threads?: number): Promise<void> {
    await this.ensureBackend(resolveThreads(threads));
  }

  async dispose(): Promise<void> {
    this.snapshot = undefined;
    this.loadedFor = undefined;
    const b = this.backend;
    this.backend = undefined;
    if (b) await b.destroy();
  }
}

