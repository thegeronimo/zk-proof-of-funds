// The staff console's server. Everything it serves is static except
// /bank-api/staff/*, which is passed to the verifier's /staff/* routes with
// the staff token the browser sent. Nothing else on the verifier is
// reachable through here: not the customer routes, not any other path.
import { env } from "cloudflare:workers";

const MAX_BODY = 1 << 20;
const PREFIX = "/bank-api";
const METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE"];

function error(status: number, code: string, message: string) {
	return new Response(JSON.stringify({ error: { code, message } }), {
		status,
		headers: { "content-type": "application/json", "cache-control": "no-store" },
	});
}

export default {
	async fetch(request) {
		const url = new URL(request.url);
		if (url.pathname === "/") return Response.redirect(new URL("/console/bank", url).toString(), 302);

		const path = url.pathname.slice(PREFIX.length);
		if (!url.pathname.startsWith(`${PREFIX}/staff/`)) return error(404, "not_found", "not found");
		if (!METHODS.includes(request.method)) return error(405, "method_not_allowed", "method not allowed");

		const headers = new Headers({ "content-type": "application/json" });
		const token = request.headers.get("authorization");
		if (token) headers.set("authorization", token);

		let body: ArrayBuffer | undefined;
		if (request.method !== "GET") {
			if (Number(request.headers.get("content-length") ?? "0") > MAX_BODY) return error(413, "too_large", "request too large");
			body = await request.arrayBuffer();
			if (body.byteLength > MAX_BODY) return error(413, "too_large", "request too large");
		}
		let upstream: Response;
		try {
			upstream = await fetch(new URL(path + url.search, env.VERIFIER_URL), { method: request.method, headers, body, redirect: "manual" });
		} catch {
			return error(502, "verifier_unreachable", "the verifier could not be reached");
		}
		return new Response(upstream.body, {
			status: upstream.status,
			headers: { "content-type": upstream.headers.get("content-type") ?? "application/json", "cache-control": "no-store" },
		});
	},
} satisfies ExportedHandler;
