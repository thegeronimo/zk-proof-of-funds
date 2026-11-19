// Whole-snapshot cache, keyed by policy + epoch + root, in the Cache API.
// The key never depends on the customer. Cached bytes are re-verified on
// every load (the root is recomputed), so a corrupted entry cannot be used.
import type { ProofRequest } from "./types";

export const LIST_CACHE_NAME = "zkpof-lists-v1";

export interface ListStore {
  get(key: string): Promise<Uint8Array | undefined>;
  put(key: string, bytes: Uint8Array): Promise<void>;
  delete(key: string): Promise<void>;
}

/** Cache key (a synthetic same-origin URL, as the Cache API requires). */
export function listCacheKey(request: Pick<ProofRequest, "policyId" | "epoch" | "solventSetRoot">): string {
  const o = (globalThis as { location?: { origin?: string } }).location?.origin ?? "http://localhost";
  return `${o}/__zkpof-list/${request.policyId}/${request.epoch}/${request.solventSetRoot}`;
}

/** The Cache API store, or undefined where the Cache API does not exist (Node, insecure contexts). */
export function cacheApiStore(): ListStore | undefined {
  const c = (globalThis as { caches?: CacheStorage }).caches;
  if (!c) return undefined;
  return {
    async get(key) {
      const cache = await c.open(LIST_CACHE_NAME);
      const hit = await cache.match(key);
      return hit ? new Uint8Array(await hit.arrayBuffer()) : undefined;
    },
    async put(key, bytes) {
      const cache = await c.open(LIST_CACHE_NAME);
      await cache.put(key, new Response(bytes as BlobPart, { headers: { "content-type": "application/octet-stream" } }));
    },
    async delete(key) {
      const cache = await c.open(LIST_CACHE_NAME);
      await cache.delete(key);
    },
  };
}
