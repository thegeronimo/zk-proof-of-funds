import { SELF, env } from "cloudflare:test";
import { expect, it } from "vite-plus/test";

const get = (path: string, init?: RequestInit) => SELF.fetch(`https://lists.example${path}`, init);

it("serves the log and lists with the headers an isolated page needs, uncached", async () => {
	await env.LISTS.put("log.jsonl", '{"kind":"policy"}\n');
	await env.LISTS.put("lists/policy-7.bin", new Uint8Array([1, 2, 3]));

	const log = await get("/log.jsonl");
	expect(log.status).toBe(200);
	expect(await log.text()).toBe('{"kind":"policy"}\n');
	expect(log.headers.get("access-control-allow-origin")).toBe("*");
	expect(log.headers.get("cross-origin-resource-policy")).toBe("cross-origin");
	expect(log.headers.get("cache-control")).toBe("no-store");

	const list = await get("/lists/policy-7.bin");
	expect(new Uint8Array(await list.arrayBuffer())).toEqual(new Uint8Array([1, 2, 3]));
	expect(list.headers.get("content-type")).toBe("application/octet-stream");
	expect(list.headers.get("cache-control")).toBe("no-store");

	const head = await get("/lists/policy-7.bin", { method: "HEAD" });
	expect(head.status).toBe(200);
	expect(head.headers.get("content-length")).toBe("3");

	const options = await get("/log.jsonl", { method: "OPTIONS" });
	expect(options.status).toBe(204);

	// A replaced log is seen at once.
	await env.LISTS.put("log.jsonl", "two\n");
	expect(await (await get("/log.jsonl")).text()).toBe("two\n");
});

it("serves nothing else from the bucket and accepts no writes", async () => {
	await env.LISTS.put("publisher-key.hex", "never");
	await env.LISTS.put("lists/../publisher-key.hex", "never");
	for (const path of ["/", "/publisher-key.hex", "/lists/", "/lists/a/b.bin", "/lists/..%2Fpublisher-key.hex", "/lists/x.txt", "/lists/missing.bin"]) {
		expect((await get(path)).status, path).toBe(404);
	}
	for (const method of ["PUT", "POST", "DELETE"]) {
		expect((await get("/log.jsonl", { method, body: method === "DELETE" ? undefined : "x" })).status).toBe(405);
	}
});
