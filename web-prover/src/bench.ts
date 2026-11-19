// Benchmark page driver: runs loadList + prove N times through the real
// worker and reports per-stage timings. Development tool only.
import { privateKeyToAccount } from "viem/accounts";
import { createProverCore } from "./core";
import { LIST_CACHE_NAME, listCacheKey } from "./core/cache";
import { viemTypedDataFor } from "./core/request";
import type { Hex, ProofRequest } from "./core/types";

interface Run {
  run: number;
  cached: boolean;
  entries: number;
  eligible: number;
  bytes: number;
  threads: number;
  wallMs: number;
  ms: Record<"fetch" | "parse" | "tree" | "locate" | "witness" | "prove" | "check", number>;
  proofBytes: number;
  usedJSHeapSize?: number;
}

const STAGES = ["fetch", "parse", "tree", "locate", "witness", "prove", "check"] as const;

function pct(sorted: number[], p: number): number {
  if (sorted.length === 0) return NaN;
  const i = Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1);
  return sorted[Math.max(0, i)] as number;
}

function round(v: number): number {
  return Math.round(v * 10) / 10;
}

async function main() {
  const q = new URLSearchParams(location.search);
  const fixture = q.get("fixture") ?? "small";
  if (!/^[a-z0-9]+$/i.test(fixture)) throw new Error("bad fixture name");
  const runs = Math.max(1, Number(q.get("runs") ?? "3") | 0);
  const threadsParam = q.get("threads");
  const threads = threadsParam ? Math.max(1, Number(threadsParam) | 0) : undefined;
  const cold = q.get("cold") === "1";
  const base = `/fixtures/${fixture}`;

  const [request, keyText] = await Promise.all([
    fetch(`${base}/request.json`).then((r) => {
      if (!r.ok) throw new Error(`no fixture ${fixture} (HTTP ${r.status})`);
      return r.json() as Promise<ProofRequest>;
    }),
    fetch(`${base}/dev-key.hex`).then((r) => r.text()),
  ]);
  const key = keyText.trim();
  const account = privateKeyToAccount((key.startsWith("0x") ? key : `0x${key}`) as Hex);
  const signature = await account.signTypedData(viemTypedDataFor(request));

  const core = createProverCore();
  const results: Run[] = [];
  try {
    for (let i = 0; i < runs; i++) {
      if (cold && i > 0) await caches.open(LIST_CACHE_NAME).then((c) => c.delete(listCacheKey(request)));
      const t0 = performance.now();
      const status = await core.loadList(request, `${base}/snapshot.bin`);
      const { bundle, timings } = await core.prove(request, signature, { threads });
      const wallMs = performance.now() - t0;
      const mem = (performance as unknown as { memory?: { usedJSHeapSize: number } }).memory;
      results.push({
        run: i,
        cached: status.cached,
        entries: status.entries,
        eligible: status.eligible,
        bytes: status.bytes,
        threads: timings.threads,
        wallMs: round(wallMs),
        ms: {
          fetch: round(status.ms.fetch),
          parse: round(status.ms.parse),
          tree: round(status.ms.tree),
          locate: round(timings.locate),
          witness: round(timings.witness),
          prove: round(timings.prove),
          check: round(timings.check),
        },
        proofBytes: (bundle.proof.length - 2) / 2,
        usedJSHeapSize: mem?.usedJSHeapSize,
      });
    }
  } finally {
    core.dispose();
  }

  const summary: Record<string, { median: number; p90: number }> = {};
  for (const s of [...STAGES, "wall"] as const) {
    const v = results.map((r) => (s === "wall" ? r.wallMs : r.ms[s])).sort((a, b) => a - b);
    summary[s] = { median: round(pct(v, 50)), p90: round(pct(v, 90)) };
  }
  return {
    fixture,
    runs,
    cold,
    requestedThreads: threads ?? null,
    threadsUsed: results[0]?.threads,
    crossOriginIsolated: self.crossOriginIsolated,
    hardwareConcurrency: navigator.hardwareConcurrency,
    userAgent: navigator.userAgent,
    note: "Run 0 includes starting the proving backend and loading the CRS inside the 'prove' stage. usedJSHeapSize is the page's heap, not the worker's.",
    perRun: results,
    summary,
  };
}

declare global {
  interface Window {
    __bench?: unknown;
  }
}

main().then(
  (res) => {
    window.__bench = res;
    (document.getElementById("result") as HTMLElement).textContent = JSON.stringify(res, null, 2);
    document.title = "bench:done";
  },
  (err: unknown) => {
    const msg = err instanceof Error ? `${err.name}: ${err.message}` : String(err);
    window.__bench = { error: msg };
    (document.getElementById("result") as HTMLElement).textContent = JSON.stringify({ error: msg }, null, 2);
    document.title = `bench:error:${msg}`;
  },
);
