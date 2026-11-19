// Main-thread side: a `ProverCore` over postMessage to the worker.
import type { WorkerCall, WorkerResult } from "./protocol";
import {
  ListMismatchError,
  NotEligibleError,
  type Hex,
  type ListStatus,
  type Membership,
  type ProofBundle,
  type ProofRequest,
  type ProveOptions,
  type ProverCore,
  type ProveStage,
  type ProveTimings,
} from "./types";

type WorkerCallBody = WorkerCall extends infer C ? (C extends { id: number } ? Omit<C, "id"> : never) : never;

interface Pending {
  resolve: (v: never) => void;
  reject: (e: Error) => void;
  onStage?: (stage: ProveStage, state: "start" | "done") => void;
}

function rebuildError(name: string, message: string): Error {
  switch (name) {
    case "ListMismatchError":
      return new ListMismatchError(message);
    case "NotEligibleError":
      return new NotEligibleError(message);
    default: {
      const e = new Error(message);
      if (name !== "Error") e.name = name;
      return e;
    }
  }
}

export class WorkerProverCore implements ProverCore {
  private worker: Worker | undefined;
  private nextId = 1;
  private readonly pending = new Map<number, Pending>();

  private ensure(): Worker {
    if (this.worker) return this.worker;
    const w = new Worker(new URL("./worker.ts", import.meta.url), { type: "module", name: "zkpof-prover" });
    w.onmessage = (e: MessageEvent<WorkerResult>) => {
      const m = e.data;
      const p = this.pending.get(m.id);
      if (!p) return;
      if (m.kind === "stage") {
        p.onStage?.(m.stage, m.state);
        return;
      }
      this.pending.delete(m.id);
      if (m.kind === "ok") p.resolve(m.value as never);
      else p.reject(rebuildError(m.name, m.message));
    };
    w.onerror = (e) => {
      const err = new Error(e.message || "the prover worker crashed");
      for (const p of this.pending.values()) p.reject(err);
      this.pending.clear();
    };
    this.worker = w;
    return w;
  }

  private call<T>(msg: WorkerCallBody, onStage?: Pending["onStage"]): Promise<T> {
    const w = this.ensure();
    const id = this.nextId++;
    return new Promise<T>((resolve, reject) => {
      this.pending.set(id, { resolve: resolve as (v: never) => void, reject, onStage });
      w.postMessage({ ...msg, id } as WorkerCall);
    });
  }

  loadList(request: ProofRequest, snapshotUrl: string): Promise<ListStatus> {
    return this.call({ method: "loadList", request, snapshotUrl });
  }

  lookup(address: Hex): Promise<Membership> {
    return this.call({ method: "lookup", address });
  }

  prove(
    request: ProofRequest,
    signature: Hex,
    options: ProveOptions = {},
  ): Promise<{ bundle: ProofBundle; timings: ProveTimings }> {
    return this.call(
      { method: "prove", request, signature, threads: options.threads, wantStages: options.onStage !== undefined },
      options.onStage,
    );
  }

  dispose(): void {
    const w = this.worker;
    this.worker = undefined;
    if (w) w.terminate(); // frees the snapshot, the SRS and the proving memory
    const err = new Error("the prover was disposed");
    for (const p of this.pending.values()) p.reject(err);
    this.pending.clear();
  }
}
