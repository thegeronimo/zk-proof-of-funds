import { SELF } from "cloudflare:test";
import { afterEach, expect, it, vi } from "vite-plus/test";

const call = (path: string, init?: RequestInit) => SELF.fetch(`https://console.example${path}`, { redirect: "manual", ...init });

function verifier() {
	const seen: { url: string; method: string; headers: Headers; body: string }[] = [];
	vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
		const req = new Request(input as RequestInfo, init);
		seen.push({ url: req.url, method: req.method, headers: req.headers, body: await req.text() });
		return Response.json({ ok: true });
	});
	return seen;
}

afterEach(() => vi.restoreAllMocks());

it("passes staff calls to the verifier's staff routes with the staff token", async () => {
	const seen = verifier();
	const res = await call("/bank-api/staff/v1/checks?limit=5", { headers: { authorization: "Bearer staff-token", cookie: "a=b" } });
	expect(res.status).toBe(200);
	expect(res.headers.get("cache-control")).toBe("no-store");
	expect(seen[0].url).toBe("http://127.0.0.1:8787/staff/v1/checks?limit=5");
	expect(seen[0].headers.get("authorization")).toBe("Bearer staff-token");
	expect(seen[0].headers.get("cookie")).toBeNull();

	await call("/bank-api/staff/v1/requirements", { method: "POST", headers: { authorization: "Bearer staff-token" }, body: '{"a":1}' });
	expect(seen[1].method).toBe("POST");
	expect(seen[1].body).toBe('{"a":1}');
});

it("reaches nothing on the verifier except its staff routes", async () => {
	const seen = verifier();
	for (const path of ["/bank-api/v1/requests", "/bank-api/v1/grants", "/bank-api/", "/bank-api/staffx/v1", "/bank-api/staff/../v1/grants", "/bank-api/staff/%2e%2e/v1/grants"]) {
		await call(path, { headers: { "x-account-id": "anyone" } });
	}
	expect(seen.every((s) => new URL(s.url).pathname.startsWith("/staff/"))).toBe(true);
	expect(seen.every((s) => s.headers.get("x-account-id") === null)).toBe(true);
	expect((await call("/bank-api/staff/v1/x", { method: "POST", body: "x".repeat((1 << 20) + 1) })).status).toBe(413);
});

it("opens on the console", async () => {
	const res = await call("/");
	expect(res.status).toBe(302);
	expect(res.headers.get("location")).toBe("https://console.example/console/bank");
});
