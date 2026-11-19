import { describe, expect, it } from "vitest";
import { fromHex } from "./bytes";
import { buildProverLink, digestOf, parseProverLink, typedDataFor } from "./index";
import { publicInputsOf, validateRequest } from "./request";
import { loadFixture } from "./testutil";

const { request, expected } = loadFixture();

describe("request encoding vs the Rust reference", () => {
  it("typedDataFor deep-equals expected.typedData", () => {
    expect(typedDataFor(request)).toEqual(expected.typedData);
  });
  it("digestOf equals expected.digest", () => {
    expect(digestOf(request)).toBe(expected.digest);
  });
  it("publicInputsOf equals expected.publicInputs (160 bytes)", () => {
    expect(publicInputsOf(request)).toBe(expected.publicInputs);
    expect(fromHex(publicInputsOf(request)).length).toBe(160);
  });
});

describe("prover links", () => {
  const link = { request, snapshotUrl: "https://lists.example/p/1.bin?x=1&y=2", returnUrl: "https://bank.example/done#a=b" };

  it("round trips", () => {
    const h = buildProverLink(link);
    expect(h.startsWith("#r=")).toBe(true);
    expect(parseProverLink(h)).toEqual(link);
    expect(parseProverLink(h.slice(1))).toEqual(link); // without the leading '#'
  });
  it("round trips without a return url and with a root-relative list", () => {
    const l = { request, snapshotUrl: "/fixtures/small/snapshot.bin" };
    expect(parseProverLink(buildProverLink(l))).toEqual(l);
  });
  it("round trips a non-ASCII request", () => {
    const r = { ...request, relyingParty: "bänk.example ✓", action: "card-tier:gold" };
    expect(parseProverLink(buildProverLink({ request: r, snapshotUrl: "https://x.example/l" })).request).toEqual(r);
  });

  const enc = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const good = enc(request);
  const bad: [string, string][] = [
    ["empty", ""],
    ["no r", "#list=https%3A%2F%2Fx.example%2Fl"],
    ["no list", `#r=${good}`],
    ["not base64url", "#r=***&list=https%3A%2F%2Fx.example%2Fl"],
    ["not json", `#r=${Buffer.from("nope").toString("base64url")}&list=https%3A%2F%2Fx.example%2Fl`],
    ["schemaVersion 2", `#r=${enc({ ...request, schemaVersion: 2 })}&list=https%3A%2F%2Fx.example%2Fl`],
    ["unknown field", `#r=${enc({ ...request, extra: 1 })}&list=https%3A%2F%2Fx.example%2Fl`],
    ["missing field", `#r=${enc({ ...request, challenge: undefined })}&list=https%3A%2F%2Fx.example%2Fl`],
    ["short account", `#r=${enc({ ...request, account: "0x1234" })}&list=https%3A%2F%2Fx.example%2Fl`],
    ["short oracle", `#r=${enc({ ...request, oracle: request.account })}&list=https%3A%2F%2Fx.example%2Fl`],
    ["non-hex challenge", `#r=${enc({ ...request, challenge: "0x" + "zz".repeat(32) })}&list=https%3A%2F%2Fx.example%2Fl`],
    ["epoch as string", `#r=${enc({ ...request, epoch: "1" })}&list=https%3A%2F%2Fx.example%2Fl`],
    ["negative minStreak", `#r=${enc({ ...request, minStreak: -1 })}&list=https%3A%2F%2Fx.example%2Fl`],
    ["fractional expiry", `#r=${enc({ ...request, expiry: 1.5 })}&list=https%3A%2F%2Fx.example%2Fl`],
    ["minStreak > u32", `#r=${enc({ ...request, minStreak: 2 ** 32 })}&list=https%3A%2F%2Fx.example%2Fl`],
    ["relyingParty number", `#r=${enc({ ...request, relyingParty: 5 })}&list=https%3A%2F%2Fx.example%2Fl`],
    ["array request", `#r=${enc([request])}&list=https%3A%2F%2Fx.example%2Fl`],
    ["javascript: list", `#r=${good}&list=javascript%3Aalert(1)`],
    ["protocol-relative list", `#r=${good}&list=%2F%2Fevil.example%2Fl`],
    ["ftp return", `#r=${good}&list=https%3A%2F%2Fx.example%2Fl&return=ftp%3A%2F%2Fx`],
    ["duplicate r", `#r=${good}&r=${good}&list=https%3A%2F%2Fx.example%2Fl`],
  ];
  for (const [name, h] of bad) {
    it(`rejects: ${name}`, () => {
      expect(() => parseProverLink(h)).toThrow();
    });
  }
  it("buildProverLink refuses an invalid request", () => {
    expect(() => buildProverLink({ request: { ...request, account: "0x00" }, snapshotUrl: "https://x.example/l" })).toThrow();
  });
  it("validateRequest lowercases hex", () => {
    expect(validateRequest({ ...request, challenge: request.challenge.toUpperCase().replace("0X", "0x") }).challenge).toBe(request.challenge);
  });
});
