// The demo bank's server.
//
//   /v1/*        forwarded to the verifier, with the secret that shows the call
//                comes from this server and the account of the visitor's session
//   /dev/config  what the customer page needs to know (no secrets)
//   anything else is a static file of the customer page
//
// STAND-IN, NOT A BANK: there is no sign-in. Each browser is given its own
// random account the first time it arrives, kept in a signed cookie, so one
// visitor never sees another's confirmations. A real bank puts its own
// customer sign-in here.
import { env } from "cloudflare:workers";

const COOKIE = "bank_session";
const MAX_BODY = 1 << 20;
const JSON_HEADERS = { "content-type": "application/json", "cache-control": "no-store" };

const b64url = (bytes: ArrayBuffer) =>
	btoa(String.fromCharCode(...new Uint8Array(bytes)))
		.replace(/\+/g, "-")
		.replace(/\//g, "_")
		.replace(/=+$/, "");

async function hmacKey(usage: "sign" | "verify") {
	return crypto.subtle.importKey("raw", new TextEncoder().encode(env.SESSION_SECRET), { name: "HMAC", hash: "SHA-256" }, false, [usage]);
}

function fromB64url(s: string): Uint8Array<ArrayBuffer> | null {
	try {
		const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/"));
		return Uint8Array.from(bin, (c) => c.charCodeAt(0));
	} catch {
		return null;
	}
}

/** The account in a valid session cookie, or null. The check is `crypto.subtle.verify`, which is constant-time. */
export async function accountFrom(cookieHeader: string | null): Promise<string | null> {
	const m = new RegExp(`(?:^|;\\s*)${COOKIE}=([^;]+)`).exec(cookieHeader ?? "");
	if (!m) return null;
	const [account, mac, extra] = m[1].split(".");
	if (!account || !mac || extra !== undefined || !/^demo-[0-9a-f-]{36}$/.test(account)) return null;
	const sig = fromB64url(mac);
	if (!sig) return null;
	const ok = await crypto.subtle.verify("HMAC", await hmacKey("verify"), sig, new TextEncoder().encode(account));
	return ok ? account : null;
}

async function newSession(secure: boolean): Promise<{ account: string; cookie: string }> {
	const account = `demo-${crypto.randomUUID()}`;
	const mac = b64url(await crypto.subtle.sign("HMAC", await hmacKey("sign"), new TextEncoder().encode(account)));
	// Lax, so the cookie comes back when the prover page sends the customer here again.
	const cookie = `${COOKIE}=${account}.${mac}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000${secure ? "; Secure" : ""}`;
	return { account, cookie };
}

function error(status: number, code: string, message: string, extra: Record<string, string> = {}) {
	return new Response(JSON.stringify({ error: { code, message } }), { status, headers: { ...JSON_HEADERS, ...extra } });
}

async function forward(request: Request, url: URL, account: string, setCookie: Record<string, string>): Promise<Response> {
	if (!["GET", "POST"].includes(request.method)) return error(405, "method_not_allowed", "method not allowed", setCookie);
	let body: ArrayBuffer | undefined;
	if (request.method === "POST") {
		// Bounded before it is read: a proof is a few kilobytes.
		if (Number(request.headers.get("content-length") ?? "0") > MAX_BODY) return error(413, "too_large", "request too large", setCookie);
		body = await request.arrayBuffer();
		if (body.byteLength > MAX_BODY) return error(413, "too_large", "request too large", setCookie);
	}
	let upstream: Response;
	try {
		// Only the path is forwarded. Whatever account or authorization the browser sent is dropped.
		upstream = await fetch(new URL(url.pathname, env.VERIFIER_URL), {
			method: request.method,
			headers: {
				authorization: `Bearer ${env.BACKEND_TOKEN}`,
				"x-account-id": account,
				"content-type": "application/json",
			},
			body,
			redirect: "manual",
		});
	} catch {
		return error(502, "verifier_unreachable", "the verifier could not be reached", setCookie);
	}
	return new Response(upstream.body, {
		status: upstream.status,
		headers: { ...JSON_HEADERS, "content-type": upstream.headers.get("content-type") ?? "application/json", ...setCookie },
	});
}

export default {
	async fetch(request) {
		const url = new URL(request.url);
		let account = await accountFrom(request.headers.get("cookie"));
		const setCookie: Record<string, string> = {};
		if (!account) {
			const fresh = await newSession(url.protocol === "https:");
			account = fresh.account;
			setCookie["set-cookie"] = fresh.cookie;
		}

		if (url.pathname.startsWith("/v1/")) return forward(request, url, account, setCookie);

		if (url.pathname === "/dev/config") {
			const config = {
				proverUrl: env.PROVER_URL,
				listUrl: env.LIST_URL,
				relyingParty: env.RELYING_PARTY,
				action: env.ACTION,
				account,
				// There is no development key on a hosted bank. Ever.
				devKeyAvailable: false,
			};
			return new Response(JSON.stringify(config), { headers: { ...JSON_HEADERS, ...setCookie } });
		}
		return error(404, "not_found", "not found", setCookie);
	},
} satisfies ExportedHandler;
