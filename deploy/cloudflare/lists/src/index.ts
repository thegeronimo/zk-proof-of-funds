// The publisher's files, readable by anyone: the signed log and the lists it names.
//
//   /log.jsonl           the log (R2 key `log.jsonl`)
//   /lists/<name>.bin    a list file (R2 key `lists/<name>.bin`)
//
// The prover page is cross-origin isolated, so every answer carries the
// cross-origin headers it needs. Nothing is cached anywhere: a withdrawal is
// a new line in the log, and it has to be seen on the next read.
import { env } from "cloudflare:workers";

const HEADERS = {
	"access-control-allow-origin": "*",
	"cross-origin-resource-policy": "cross-origin",
	"cache-control": "no-store",
	"x-content-type-options": "nosniff",
};

const LIST = /^\/lists\/[A-Za-z0-9][A-Za-z0-9._-]{0,99}\.bin$/;

/** The R2 key and content type for a path, or null for anything else. */
export function keyFor(pathname: string): { key: string; type: string } | null {
	if (pathname === "/log.jsonl") return { key: "log.jsonl", type: "application/x-ndjson" };
	if (LIST.test(pathname)) return { key: pathname.slice(1), type: "application/octet-stream" };
	return null;
}

export default {
	async fetch(request) {
		const found = keyFor(new URL(request.url).pathname);
		if (!found) return new Response("not found\n", { status: 404, headers: HEADERS });
		if (request.method === "OPTIONS") {
			return new Response(null, { status: 204, headers: { ...HEADERS, "access-control-allow-methods": "GET, HEAD, OPTIONS" } });
		}
		if (request.method !== "GET" && request.method !== "HEAD") {
			return new Response("method not allowed\n", { status: 405, headers: { ...HEADERS, allow: "GET, HEAD, OPTIONS" } });
		}
		const headers = { ...HEADERS, "content-type": found.type };
		if (request.method === "HEAD") {
			const head = await env.LISTS.head(found.key);
			if (!head) return new Response(null, { status: 404, headers: HEADERS });
			return new Response(null, { headers: { ...headers, "content-length": String(head.size) } });
		}
		const object = await env.LISTS.get(found.key);
		if (!object) return new Response("not found\n", { status: 404, headers: HEADERS });
		// Streamed, never buffered: a list can be many megabytes.
		return new Response(object.body, { headers: { ...headers, "content-length": String(object.size) } });
	},
} satisfies ExportedHandler;
