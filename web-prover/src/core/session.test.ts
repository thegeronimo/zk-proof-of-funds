// loadList's download hardening, with a stubbed list URL (fast; no proving, no bb.js).
import { afterEach, describe, expect, it, vi } from "vitest";
import { MAX_LIST_BYTES, ProverSession } from "./session";
import { loadFixture } from "./testutil";
import { ListMismatchError } from "./types";

const { request, snapshot } = loadFixture();
const mk = () => new ProverSession({ loadVk: async () => new Uint8Array() });
afterEach(() => vi.unstubAllGlobals());

describe("loadList size cap", () => {
  it("the cap is the header plus 2^24 entries of 24 bytes", () => {
    expect(MAX_LIST_BYTES).toBe(84 + 24 * 16777216);
  });

  it("still accepts a normal list delivered as a stream", async () => {
    vi.stubGlobal("fetch", async () => new Response(new Blob([snapshot as BlobPart]).stream()));
    const s = await mk().loadList(request, "http://list.test/s.bin");
    expect(s.bytes).toBe(snapshot.length);
  });

  it("rejects early on a Content-Length above the cap, without reading the body", async () => {
    let pulled = 0;
    const body = new ReadableStream<Uint8Array>({
      pull(c) {
        pulled++;
        c.enqueue(new Uint8Array(10));
      },
    });
    vi.stubGlobal("fetch", async () => new Response(body, { headers: { "content-length": String(MAX_LIST_BYTES + 1) } }));
    const e = await mk().loadList(request, "http://list.test/s.bin").catch((x) => x);
    expect(e).toBeInstanceOf(Error);
    expect(e).not.toBeInstanceOf(ListMismatchError);
    expect(String(e.message)).toMatch(/too large/);
    expect(pulled).toBeLessThanOrEqual(1);
  });

  it("aborts a stream that has no (or a lying) Content-Length once it passes the cap", async () => {
    const chunk = new Uint8Array(1 << 24); // one shared 16 MiB buffer, so the test itself stays small
    let sent = 0;
    let cancelled = false;
    const body = new ReadableStream<Uint8Array>({
      pull(c) {
        sent += chunk.length;
        c.enqueue(chunk);
      },
      cancel() {
        cancelled = true;
      },
    });
    vi.stubGlobal("fetch", async () => new Response(body, { headers: { "content-length": "100" } }));
    const e = await mk().loadList(request, "http://list.test/s.bin").catch((x) => x);
    expect(e).toBeInstanceOf(Error);
    expect(e).not.toBeInstanceOf(ListMismatchError);
    expect(String(e.message)).toMatch(/too large/);
    expect(cancelled).toBe(true);
    expect(sent).toBeLessThanOrEqual(MAX_LIST_BYTES + 2 * chunk.length); // stopped at the cap, not at the end of the stream
  });

  it("exactly the cap is not refused for size (it fails as a malformed list instead)", async () => {
    vi.stubGlobal("fetch", async () => new Response(new Uint8Array(MAX_LIST_BYTES)));
    const e = await mk().loadList(request, "http://list.test/s.bin").catch((x) => x);
    expect(e).toBeInstanceOf(ListMismatchError);
    expect(String(e.message)).not.toMatch(/too large/);
  });
});
