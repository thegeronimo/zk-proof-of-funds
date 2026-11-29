import { SELF } from "cloudflare:test";
import { afterEach, expect, it, vi } from "vite-plus/test";

const BANK = "https://bank.example";
const call = (path: string, init?: RequestInit) => SELF.fetch(`${BANK}${path}`, init);
const cookieOf = (r: Response) => (r.headers.get("set-cookie") ?? "").split(";")[0];

/** Stands in for the verifier: records what it was sent. */
function verifier(answer: () => Response = () => Response.json({ grants: [] })) {
	const seen: { url: string; method: string; headers: Headers; body: string }[] = [];
	vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
		const req = new Request(input as RequestInfo, init);
		seen.push({ url: req.url, method: req.method, headers: req.headers, body: await req.text() });
		return answer();
	});
	return seen;
}

afterEach(() => vi.restoreAllMocks());

it("gives each visitor their own account and tells the page nothing secret", async () => {
	const a = await call("/dev/config");
	const b = await call("/dev/config");
	const ca = await a.json<Record<string, unknown>>();
	const cb = await b.json<Record<string, unknown>>();
	expect(ca.account).toMatch(/^demo-[0-9a-f-]{36}$/);
	expect(ca.account).not.toBe(cb.account);
	expect(ca.devKeyAvailable).toBe(false);
	expect(Object.keys(ca).sort()).toEqual(["account", "action", "devKeyAvailable", "listUrl", "proverUrl", "relyingParty"]);
	expect(JSON.stringify(ca)).not.toContain("test-");
	const cookie = a.headers.get("set-cookie") ?? "";
	expect(cookie).toContain("HttpOnly");
	expect(cookie).toContain("Secure");
	expect(cookie).toContain("SameSite=Lax");

	// The same browser keeps its account and gets no new cookie.
	const again = await call("/dev/config", { headers: { cookie: cookieOf(a) } });
	expect((await again.json<Record<string, unknown>>()).account).toBe(ca.account);
	expect(again.headers.get("set-cookie")).toBeNull();
});

it("forwards customer calls with the backend secret and the session's account, never the browser's", async () => {
	const seen = verifier(() => Response.json({ grant: { id: 1 } }));
	const first = await call("/dev/config");
	const account = (await first.json<{ account: string }>()).account;

	const res = await call("/v1/proofs?x=1", {
		method: "POST",
		headers: { cookie: cookieOf(first), "x-account-id": "someone-else", authorization: "Bearer stolen", "content-type": "application/json" },
		body: '{"challenge":"0x01"}',
	});
	expect(res.status).toBe(200);
	expect(res.headers.get("cache-control")).toBe("no-store");
	expect(seen).toHaveLength(1);
	expect(seen[0].url).toBe("http://127.0.0.1:8787/v1/proofs");
	expect(seen[0].headers.get("x-account-id")).toBe(account);
	expect(seen[0].headers.get("authorization")).toBe("Bearer test-backend-token");
	expect(seen[0].headers.get("cookie")).toBeNull();
	expect(seen[0].body).toBe('{"challenge":"0x01"}');
});

it("does not accept a forged or altered session", async () => {
	const seen = verifier();
	const real = cookieOf(await call("/dev/config"));
	const [name, value] = real.split("=");
	const [account, mac] = value.split(".");
	const other = `demo-${crypto.randomUUID()}`;
	for (const forged of [`${name}=${other}.${mac}`, `${name}=${account}.AAAA`, `${name}=${account}`, `${name}=demo-customer-1.${mac}`, `${name}=${account}.${mac}.x`]) {
		const res = await call("/v1/grants", { headers: { cookie: forged } });
		const used = seen.at(-1)!.headers.get("x-account-id");
		expect(used, forged).not.toBe(other);
		expect(used, forged).not.toBe(account);
		expect(res.headers.get("set-cookie"), forged).toContain("bank_session=demo-");
	}
});

it("reaches only the customer routes, bounds what it forwards, and has no development key", async () => {
	const seen = verifier();
	expect((await call("/dev/dev-key")).status).toBe(404);
	expect((await call("/dev/other")).status).toBe(404);
	expect((await call("/v1/grants", { method: "DELETE" })).status).toBe(405);
	expect((await call("/v1/proofs", { method: "POST", body: "x".repeat((1 << 20) + 1) })).status).toBe(413);
	expect(seen).toHaveLength(0);
	// A path under /v1 cannot climb out to the staff routes.
	await call("/v1/../staff/v1/overview");
	expect(seen.every((s) => new URL(s.url).pathname.startsWith("/v1/"))).toBe(true);

	vi.restoreAllMocks();
	vi.spyOn(globalThis, "fetch").mockRejectedValue(new Error("down"));
	const down = await call("/v1/grants");
	expect(down.status).toBe(502);
	expect((await down.json<{ error: { code: string } }>()).error.code).toBe("verifier_unreachable");
});
