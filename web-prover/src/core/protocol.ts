// Messages between the client (main thread) and the worker.
import type { Hex, ListStatus, Membership, ProofBundle, ProofRequest, ProveStage, ProveTimings } from "./types";

export type WorkerCall =
  | { id: number; method: "loadList"; request: ProofRequest; snapshotUrl: string }
  | { id: number; method: "lookup"; address: Hex }
  | { id: number; method: "prove"; request: ProofRequest; signature: Hex; threads?: number; wantStages: boolean }
  | { id: number; method: "dispose" };

export type WorkerResult =
  | { id: number; kind: "ok"; value: ListStatus | Membership | { bundle: ProofBundle; timings: ProveTimings } | null }
  | { id: number; kind: "error"; name: string; message: string }
  | { id: number; kind: "stage"; stage: ProveStage; state: "start" | "done" };
