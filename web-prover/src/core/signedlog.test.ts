// The browser's log check against the vector the Rust implementation wrote.
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import { configHashOf, entryDigest, parseLog, readSignedRootImpl, verifyLog, type ListEntry, type PolicyEntry } from "./signedlog";
import type { Hex, ProofRequest } from "./types";

const vector = JSON.parse(
  readFileSync(fileURLToPath(new URL("../../../crates/modea-core/testdata/signed-log-vector.json", import.meta.url)), "utf8"),
) as { chainId: number; publisher: Hex; policyId: Hex; configHash: Hex; head: Hex; digests: Hex[]; log: string };

const entries = () => parseLog(vector.log);
const lines = () => vector.log.trim().split("\n");

describe("signed list log (Rust vector)", () => {
  it("computes the same digests, fingerprint and head as Rust", async () => {
    const e = entries();
    expect(e.map((x) => entryDigest(x, vector.chainId))).toEqual(vector.digests);
    expect(configHashOf((e[0] as PolicyEntry).policy)).toBe(vector.configHash);
    const st = await verifyLog(e, vector.chainId, vector.publisher);
    expect(st.head).toBe(vector.head);
    expect(st.len).toBe(4);
    expect(st.lists.get(`${vector.policyId}:5`)?.withdrawn).toBe(true);
    expect(st.lists.get(`${vector.policyId}:6`)?.withdrawn).toBe(false);
  });

  it("rejects another signer, another chain, edits, gaps and reordering", async () => {
    const e = entries();
    const other = ("0x" + "12".repeat(20)) as Hex;
    await expect(verifyLog(e, vector.chainId, other)).rejects.toThrow(/not signed by the publisher/);
    await expect(verifyLog(e, vector.chainId + 1, vector.publisher)).rejects.toThrow();
    const edited = entries();
    (edited[1] as ListEntry).validUntil += 1;
    await expect(verifyLog(edited, vector.chainId, vector.publisher)).rejects.toThrow(/not signed by the publisher|bad signature/);
    await expect(verifyLog([e[0]!, e[2]!], vector.chainId, vector.publisher)).rejects.toThrow(/seq/);
    await expect(verifyLog(e.slice(1), vector.chainId, vector.publisher)).rejects.toThrow(/seq/);
    const swapped = [e[0]!, { ...e[2]!, seq: 1 }, { ...e[1]!, seq: 2 }];
    await expect(verifyLog(swapped, vector.chainId, vector.publisher)).rejects.toThrow(/does not follow/);
  });

  it("parses strictly", () => {
    const [policy, list] = lines();
    expect(() => parseLog(list!.replace("{", '{"extra":1,'))).toThrow(/unknown field/);
    expect(() => parseLog(list!.replace('"epoch":5,', ""))).toThrow(/missing field/);
    expect(() => parseLog(list!.replace('"epoch":5', '"epoch":"5"'))).toThrow(/epoch/);
    expect(() => parseLog(policy!.replace('"10000000000"', "10000000000"))).toThrow(/thresholdWei/);
    expect(() => parseLog(policy!.replace('"10000000000"', '"010000000000"'))).toThrow(/thresholdWei/);
    expect(() => parseLog(list!.replace('"kind":"list"', '"kind":"other"'))).toThrow(/unknown kind/);
    expect(() => parseLog("not json")).toThrow(/not valid JSON/);
  });
});

describe("reading a list for a request", () => {
  afterEach(() => vi.unstubAllGlobals());
  const request = (epoch: number): ProofRequest => ({
    schemaVersion: 1,
    chainId: vector.chainId,
    oracle: vector.publisher,
    relyingParty: "bank.example",
    account: ("0x" + "11".repeat(32)) as Hex,
    action: "a",
    policyId: vector.policyId,
    epoch,
    solventSetRoot: ("0x" + "66".repeat(32)) as Hex,
    minStreak: 1,
    challenge: ("0x" + "22".repeat(32)) as Hex,
    expiry: 2_000_000_000,
  });
  const serve = (body: string, status = 200) =>
    vi.stubGlobal("fetch", vi.fn(async () => new Response(body, { status })));

  it("returns the signed list as the publisher's word, and flags a withdrawn one", async () => {
    serve(vector.log);
    const live = await readSignedRootImpl("https://x.example/log", vector.publisher, request(6), 5_000);
    expect(live).toEqual({
      chainId: vector.chainId,
      root: "0x" + "66".repeat(32),
      epoch: 6,
      memberCount: 4,
      provenance: 0,
      revoked: false,
      source: "signed-log",
    });
    const gone = await readSignedRootImpl("https://x.example/log", vector.publisher, request(5), 5_000);
    expect(gone.revoked).toBe(true);
  });

  it("treats a missing or expired list as not published, and a bad log or a failed fetch as an error", async () => {
    serve(vector.log);
    await expect(readSignedRootImpl("u", vector.publisher, request(9), 5_000)).rejects.toMatchObject({ name: "RootNotPublishedError" });
    await expect(readSignedRootImpl("u", vector.publisher, request(6), 10_001)).rejects.toMatchObject({ name: "RootNotPublishedError" });
    const other = ("0x" + "12".repeat(20)) as Hex;
    await expect(readSignedRootImpl("u", other, request(6), 5_000)).rejects.toThrow(/not signed by the publisher/);
    serve("", 404);
    await expect(readSignedRootImpl("u", vector.publisher, request(6), 5_000)).rejects.toThrow(/HTTP 404/);
    // An empty log has no lists: not published, not an error.
    serve("");
    await expect(readSignedRootImpl("u", vector.publisher, request(6), 5_000)).rejects.toMatchObject({ name: "RootNotPublishedError" });
  });
});
