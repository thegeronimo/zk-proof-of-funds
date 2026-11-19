// Web Worker entry. Holds the snapshot and does all proving; the page never
// sees a public key, a path or a witness.
import { BackendType } from "@aztec/bb.js";
import { cacheApiStore } from "./cache";
import { loadVkFromBundle } from "./assets";
import type { WorkerCall, WorkerResult } from "./protocol";
import { ProverSession } from "./session";

// Pin the WASM backend: inside a worker bb.js would otherwise try its native
// backends first (which do not exist in a browser) and fall back to this anyway.
// Direct mode runs the proving on this worker and spawns thread workers from it.
const session = new ProverSession({
  store: cacheApiStore(),
  loadVk: loadVkFromBundle,
  bb: { backend: BackendType.Wasm },
});
const ctx = self as unknown as {
  postMessage(m: WorkerResult): void;
  onmessage: ((e: MessageEvent<WorkerCall>) => void) | null;
};

ctx.onmessage = (e) => {
  void handle(e.data);
};

async function handle(call: WorkerCall): Promise<void> {
  try {
    let value: Extract<WorkerResult, { kind: "ok" }>["value"] = null;
    switch (call.method) {
      case "loadList":
        value = await session.loadList(call.request, call.snapshotUrl);
        // Start the proving backend now, in the background, so the first
        // proof does not wait for it. A failure here is retried by prove().
        void session.warm().catch(() => {});
        break;
      case "lookup":
        value = await session.lookup(call.address);
        break;
      case "prove":
        value = await session.prove(call.request, call.signature, {
          threads: call.threads,
          onStage: call.wantStages
            ? (stage, state) => ctx.postMessage({ id: call.id, kind: "stage", stage, state })
            : undefined,
        });
        break;
      case "dispose":
        await session.dispose();
        break;
    }
    ctx.postMessage({ id: call.id, kind: "ok", value });
  } catch (err) {
    const e = err instanceof Error ? err : new Error(String(err));
    // The class name crosses the boundary so the client can rethrow the right type.
    ctx.postMessage({ id: call.id, kind: "error", name: e.name, message: e.message });
  }
}
