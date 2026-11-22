// Publisher-signed sources: allowlist parsing, and the words the page uses.
import { describe, expect, it } from "vitest";
import { findSource, mergeSources, parseAllowedOracles, parseAllowedPublishers } from "./config";
import { connectBlockReason, initialState, provenanceLine, reducer, sourceIsSigned, sourceWords } from "./flow";
import type { Hex, ProofRequest } from "../core/types";

const PUB = ("0x" + "ab".repeat(20)) as Hex;
const CONTRACT = ("0x" + "cd".repeat(20)) as Hex;
const ROOT = ("0x" + "11".repeat(32)) as Hex;
const request = (oracle: Hex): ProofRequest => ({
  schemaVersion: 1,
  chainId: 1,
  oracle,
  relyingParty: "Bank",
  account: ("0x" + "01".repeat(32)) as Hex,
  action: "card-tier:gold",
  policyId: ("0x" + "02".repeat(32)) as Hex,
  epoch: 7,
  solventSetRoot: ROOT,
  minStreak: 1,
  challenge: ("0x" + "03".repeat(32)) as Hex,
  expiry: 2_000_000,
});

describe("VITE_ALLOWED_PUBLISHERS", () => {
  it("accepts chain:address=url, keeps '=' and ':' inside the URL, and drops anything malformed", () => {
    const up = "0x" + "AB".repeat(20);
    expect(parseAllowedPublishers(`1:${up}=https://lists.example/log.jsonl?a=b , 5:${PUB}=/log.jsonl`)).toEqual([
      { chainId: 1, oracle: PUB, logUrl: "https://lists.example/log.jsonl?a=b" },
      { chainId: 5, oracle: PUB, logUrl: "/log.jsonl" },
    ]);
    for (const bad of [
      "", undefined, "junk", `1:${PUB}`, `1:${PUB}=`, `1:${PUB}=javascript:alert(1)`, `1:${PUB}=//evil.example/l`,
      `0:${PUB}=https://x.example/l`, `1:0x1234=https://x.example/l`, `1:${PUB}=ftp://x.example/l`,
    ]) {
      expect(parseAllowedPublishers(bad)).toEqual([]);
    }
  });

  it("an address listed as both a contract and a publisher is trusted as neither", () => {
    const oracles = parseAllowedOracles(`1:${PUB},1:${CONTRACT}`);
    const publishers = parseAllowedPublishers(`1:${PUB}=/log,5:${PUB}=/log5`);
    const merged = mergeSources(oracles, publishers);
    expect(merged).toEqual([
      { chainId: 1, oracle: CONTRACT },
      { chainId: 5, oracle: PUB, logUrl: "/log5" },
    ]);
    expect(findSource(merged, 1, PUB)).toBeUndefined();
    expect(findSource(merged, 5, PUB.toUpperCase().replace("0X", "0x"))?.logUrl).toBe("/log5");
  });
});

describe("wording follows the kind of source", () => {
  const signed = initialState({ request: request(PUB), snapshotUrl: "/l", allowedOracles: parseAllowedPublishers(`1:${PUB}=/log`) }, 1_000);
  const chain = initialState({ request: request(CONTRACT), snapshotUrl: "/l", allowedOracles: parseAllowedOracles(`1:${CONTRACT}`) }, 1_000);

  it("never says Ethereum for a signed source, and still does for a contract", () => {
    expect(sourceIsSigned(signed)).toBe(true);
    expect(sourceIsSigned(chain)).toBe(false);
    expect(sourceWords(signed).on).toBe("in the publisher's signed log");
    expect(connectBlockReason(signed)).toMatch(/publisher's signed log/);
    expect(connectBlockReason(signed)).not.toMatch(/Ethereum/);
    expect(connectBlockReason(chain)).toMatch(/Ethereum/);
    expect(provenanceLine(0, true)).toMatch(/Signed by the publisher/);
    expect(provenanceLine(0, true)).not.toMatch(/Ethereum|chain/);
  });

  it("a publisher this build does not list is an unknown source, and a withdrawn signed list is a hard stop", () => {
    const unknown = initialState({ request: request(CONTRACT), snapshotUrl: "/l", allowedOracles: parseAllowedPublishers(`1:${PUB}=/log`) }, 1_000);
    expect(unknown.hardStop?.cause).toBe("unknown-oracle");
    const withdrawn = reducer(signed, {
      type: "ROOT_OK",
      published: { chainId: 1, root: ROOT, epoch: 7, memberCount: 3, provenance: 0, revoked: true, source: "signed-log" },
    });
    expect(withdrawn.hardStop?.cause).toBe("revoked");
  });
});
