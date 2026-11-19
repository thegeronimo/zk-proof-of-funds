import { describe, expect, it } from "vitest";
import {
  MIN_ANONYMITY,
  buildSendUrl,
  canConnect,
  connectBlockReason,
  provenanceLine,
  shouldLoadList,
  shouldReadRoot,
  streakPhrase,
  walletStatement,
  walletsMeet,
  formatCountdown,
  humanAction,
  initialState,
  isTerminal,
  proveRows,
  reducer,
  safeReturnUrl,
  sendHost,
  type Event,
  type Phase,
  type State,
} from "./flow";
import { isAllowedOracle, parseAllowedOracles, type AllowedOracle } from "./config";
import type { Hex, ListStatus, ProofBundle, ProofRequest, PublishedRoot } from "../core/types";

const ROOT = ("0x" + "ab".repeat(32)) as Hex;
const OTHER = ("0x" + "cd".repeat(32)) as Hex;
const ADDR = ("0x" + "11".repeat(20)) as Hex;
const SIG = ("0x" + "22".repeat(65)) as Hex;
const NOW = 1_000_000;

const request: ProofRequest = {
  schemaVersion: 1,
  chainId: 1,
  oracle: ("0x" + "00".repeat(20)) as Hex,
  relyingParty: "Bank",
  account: ("0x" + "01".repeat(32)) as Hex,
  action: "card-tier:gold",
  policyId: ("0x" + "02".repeat(32)) as Hex,
  epoch: 7,
  solventSetRoot: ROOT,
  minStreak: 3,
  challenge: ("0x" + "deadbeef" + "00".repeat(28)) as Hex,
  expiry: NOW + 600,
};
const published = (over: Partial<PublishedRoot> = {}): PublishedRoot => ({
  chainId: 1,
  root: ROOT,
  epoch: 7,
  memberCount: 300000,
  provenance: 2,
  revoked: false,
  ...over,
});
const list = (over: Partial<ListStatus> = {}): ListStatus => ({
  root: ROOT,
  entries: 300000,
  eligible: 5000,
  bytes: 1,
  cached: false,
  ms: { fetch: 1, parse: 1, tree: 1 },
  ...over,
});
const bundle: ProofBundle = {
  statementVersion: 1,
  challenge: request.challenge,
  proof: "0xaa",
  publicInputs: "0xbb",
};

const ALLOWED: AllowedOracle[] = [{ chainId: request.chainId, oracle: request.oracle }];
const start = (returnUrl?: string): State =>
  initialState({ request, snapshotUrl: "https://lists.example/x.json", returnUrl, allowedOracles: ALLOWED }, NOW);
const run = (s: State, ...events: Event[]) => events.reduce(reducer, s);

const confirmed = () => run(start(), { type: "ROOT_OK", published: published() });
/** Root confirmed and list verified: the only state in which connecting is possible. */
const ready = () => run(confirmed(), { type: "LIST_OK", list: list() });
const onConnect = () => run(ready(), { type: "GO_CONNECT" });
const inLookup = () => run(onConnect(), { type: "WALLET_CONNECTED", address: ADDR });
const onSign = () =>
  run(inLookup(), { type: "LOOKUP_RESULT", membership: { found: true, streak: 4, qualifies: true } });
const proving = () => run(onSign(), { type: "SIGN_START" }, { type: "SIGNED", signature: SIG });
const done = () => run(proving(), { type: "PROVE_DONE", bundle });

describe("initial state", () => {
  it("starts on review", () => expect(start().phase).toBe("review"));
  it("is invalid when the link failed to parse", () => {
    const s = initialState({ error: "bad" }, NOW);
    expect(s.phase).toBe("invalid");
    expect(reducer(s, { type: "GO_CONNECT" }).phase).toBe("invalid");
  });
  it("is expired when expiry is already past", () => {
    expect(initialState({ request: { ...request, expiry: NOW - 1 }, snapshotUrl: "x", allowedOracles: ALLOWED }, NOW).phase).toBe("expired");
    expect(initialState({ request: { ...request, expiry: NOW }, snapshotUrl: "x", allowedOracles: ALLOWED }, NOW).phase).toBe("expired");
  });
  it("drops an unsafe returnUrl", () => {
    expect(start("javascript:alert(1)").returnUrl).toBeNull();
    expect(start("https://bank.example/back").returnUrl).toBe("https://bank.example/back");
  });
});

describe("connect gate", () => {
  it("cannot connect before the root is confirmed", () => {
    const s = start();
    expect(reducer(s, { type: "GO_CONNECT" }).phase).toBe("review");
    const checking = run(s, { type: "LIST_OK", list: list() });
    expect(reducer(checking, { type: "GO_CONNECT" }).phase).toBe("review");
    const failed = run(s, { type: "ROOT_FAILED", reason: "no-rpc", message: "x" }, { type: "LIST_OK", list: list() });
    expect(reducer(failed, { type: "GO_CONNECT" }).phase).toBe("review");
    const net = run(s, { type: "ROOT_FAILED", reason: "network", message: "x" });
    expect(reducer(net, { type: "GO_CONNECT" }).phase).toBe("review");
  });
  it("cannot connect until the list is verified, even with the root confirmed", () => {
    expect(canConnect(confirmed())).toBe(false);
    expect(reducer(confirmed(), { type: "GO_CONNECT" }).phase).toBe("review");
    expect(connectBlockReason(confirmed())).toBe("Getting the published list…");
    const failedList = run(confirmed(), { type: "LIST_FAILED", kind: "network", message: "x" });
    expect(reducer(failedList, { type: "GO_CONNECT" }).phase).toBe("review");
    expect(canConnect(failedList)).toBe(false);
  });
  it("cannot connect on a verified list alone, and either arrival order opens the gate", () => {
    const listOnly = run(start(), { type: "LIST_OK", list: list() });
    expect(canConnect(listOnly)).toBe(false);
    expect(reducer(listOnly, { type: "GO_CONNECT" }).phase).toBe("review");
    expect(canConnect(run(listOnly, { type: "ROOT_OK", published: published() }))).toBe(true);
    expect(canConnect(ready())).toBe(true);
    expect(connectBlockReason(ready())).toBeNull();
  });
  it("the selector and the reducer agree in every state we can build", () => {
    const states = [start(), confirmed(), ready(), run(start(), { type: "LIST_OK", list: list() })];
    for (const st of states) expect(reducer(st, { type: "GO_CONNECT" }).phase === "connect").toBe(canConnect(st));
  });
  it("cannot receive a wallet address outside the connect phase", () => {
    expect(reducer(start(), { type: "WALLET_CONNECTED", address: ADDR }).address).toBeNull();
    expect(reducer(confirmed(), { type: "WALLET_CONNECTED", address: ADDR }).phase).toBe("review");
  });
  it("connects once the root is confirmed", () => {
    expect(onConnect().phase).toBe("connect");
  });
  it("goes back to review", () => {
    expect(reducer(onConnect(), { type: "BACK_TO_REVIEW" }).phase).toBe("review");
  });
  it("a network failure is retryable, not a hard stop", () => {
    const f = run(start(), { type: "ROOT_FAILED", reason: "network", message: "offline" });
    expect(f.phase).toBe("review");
    const r = reducer(f, { type: "ROOT_RETRY" });
    expect(r.rootCheck.status).toBe("checking");
    expect(r.rootAttempt).toBe(1);
    expect(run(r, { type: "ROOT_OK", published: published() }).rootCheck.status).toBe("confirmed");
  });
  it("no-rpc fails closed and cannot be retried", () => {
    const f = run(start(), { type: "ROOT_FAILED", reason: "no-rpc", message: "unset" });
    expect(f.rootCheck).toMatchObject({ status: "failed", reason: "no-rpc" });
    expect(reducer(f, { type: "ROOT_RETRY" }).rootCheck.status).toBe("failed");
  });
  it("list download failure is retryable", () => {
    const f = run(start(), { type: "LIST_FAILED", kind: "network", message: "x" });
    expect(f.phase).toBe("review");
    expect(f.listCheck.status).toBe("failed");
    expect(reducer(f, { type: "LIST_RETRY" })).toMatchObject({ listAttempt: 1, listCheck: { status: "loading" } });
  });
});

describe("hard stop", () => {
  const causes: [string, Event, string][] = [
    ["published root differs", { type: "ROOT_OK", published: published({ root: OTHER }) }, "root-mismatch"],
    ["root is revoked", { type: "ROOT_OK", published: published({ revoked: true }) }, "revoked"],
    ["chain id differs", { type: "ROOT_OK", published: published({ chainId: 5 }) }, "chain-mismatch"],
    ["list throws ListMismatchError", { type: "LIST_FAILED", kind: "mismatch", message: "m" }, "list-mismatch"],
    ["list reports a different root", { type: "LIST_OK", list: list({ root: OTHER }) }, "list-mismatch"],
  ];
  const everything: Event[] = [
    { type: "ROOT_OK", published: published() },
    { type: "ROOT_FAILED", reason: "network", message: "x" },
    { type: "ROOT_RETRY" },
    { type: "LIST_OK", list: list() },
    { type: "LIST_FAILED", kind: "network", message: "x" },
    { type: "LIST_RETRY" },
    { type: "GO_CONNECT" },
    { type: "BACK_TO_REVIEW" },
    { type: "WALLET_CONNECTED", address: ADDR },
    { type: "LOOKUP_RESULT", membership: { found: true, qualifies: true } },
    { type: "TRY_ANOTHER" },
    { type: "SMALL_CONTINUE" },
    { type: "SIGN_START" },
    { type: "SIGNED", signature: SIG },
    { type: "PROVE_DONE", bundle },
    { type: "SENT" },
  ];
  for (const [name, ev, cause] of causes) {
    it(`${name} leads to hard-stop and nothing leaves it`, () => {
      const s = run(start(), ev);
      expect(s.phase).toBe("hard-stop");
      expect(s.hardStop?.cause).toBe(cause);
      for (const e of everything) expect(reducer(s, e).phase).toBe("hard-stop");
      expect(reducer(s, { type: "TICK", now: NOW + 10_000 }).phase).toBe("hard-stop");
    });
  }
  // Reaching connect with an unverified list is no longer possible (see "connect gate"); these build the
  // states directly to prove a late list mismatch still hard-stops wherever it arrives.
  it("a list mismatch arriving at connect still hard-stops", () => {
    const s = run({ ...onConnect(), listCheck: { status: "loading" } }, { type: "LIST_FAILED", kind: "mismatch", message: "m" });
    expect(s.phase).toBe("hard-stop");
    expect(reducer(s, { type: "WALLET_CONNECTED", address: ADDR }).address).toBeNull();
  });
  it("a list mismatch arriving at lookup or sign still hard-stops and wipes wallet data", () => {
    const s = run({ ...inLookup(), listCheck: { status: "loading" } }, { type: "LIST_FAILED", kind: "mismatch", message: "m" });
    expect(s).toMatchObject({ phase: "hard-stop", address: null });
    const t = run(onSign(), { type: "LIST_FAILED", kind: "mismatch", message: "m" });
    expect(t).toMatchObject({ phase: "hard-stop", address: null, membership: null });
  });
  it("copy about the wallet is truthful", () => {
    expect(run(start(), { type: "LIST_FAILED", kind: "mismatch", message: "m" }).walletConnected).toBe(false);
    expect(run(inLookup(), { type: "ROOT_OK", published: published({ root: OTHER }) }).walletConnected).toBe(true);
    expect(walletStatement(false, "Bank")).toBe("Your wallet was never connected and nothing was sent to Bank.");
    expect(walletStatement(true, "Bank")).toBe("Nothing was sent to Bank, and your wallet has been disconnected from this page.");
    expect(walletStatement(true, "Bank")).not.toMatch(/never connected/);
  });
});

describe("trusted list source (allowlist)", () => {
  const link = (allowedOracles?: AllowedOracle[], over: Partial<ProofRequest> = {}) =>
    initialState({ request: { ...request, ...over }, snapshotUrl: "https://lists.example/x.json", allowedOracles }, NOW);

  it("an allowlisted oracle (any address case) is read", () => {
    expect(shouldReadRoot(start())).toBe(true);
    const upper = link([{ chainId: 1, oracle: request.oracle }], { oracle: ("0x" + "AB".repeat(20)) as Hex });
    expect(upper.phase).toBe("hard-stop"); // different address
    const same = link(parseAllowedOracles(`1:0x${"AB".repeat(20)}`), { oracle: ("0x" + "ab".repeat(20)) as Hex });
    expect(same.phase).toBe("review");
    expect(shouldReadRoot(same)).toBe(true);
  });
  it("an oracle not on the allowlist is a hard stop with its own cause and no root read", () => {
    const s = link(ALLOWED, { oracle: ("0x" + "ee".repeat(20)) as Hex });
    expect(s.phase).toBe("hard-stop");
    expect(s.hardStop?.cause).toBe("unknown-oracle");
    expect(shouldReadRoot(s)).toBe(false);
    // the right oracle on the wrong chain is also unrecognised
    expect(link(ALLOWED, { chainId: 5 }).hardStop?.cause).toBe("unknown-oracle");
  });
  it("a late ROOT_OK can never rescue an unrecognised oracle", () => {
    const s = link(ALLOWED, { oracle: ("0x" + "ee".repeat(20)) as Hex });
    expect(reducer(s, { type: "ROOT_OK", published: published() }).phase).toBe("hard-stop");
    // and an oracle swapped in after the fact is refused by the reducer itself
    const swapped = { ...start(), request: { ...request, oracle: ("0x" + "ee".repeat(20)) as Hex } };
    expect(run(swapped, { type: "ROOT_OK", published: published() }).hardStop?.cause).toBe("unknown-oracle");
  });
  it("an empty or unset allowlist fails closed like 'no RPC': connect disabled, nothing read, no retry", () => {
    for (const none of [undefined, [], parseAllowedOracles(""), parseAllowedOracles("junk")]) {
      const s = link(none);
      expect(s.phase).toBe("review");
      expect(s.rootCheck).toMatchObject({ status: "failed", reason: "no-source", message: "This prover is not configured with a trusted list source." });
      expect(shouldReadRoot(s)).toBe(false);
      expect(shouldLoadList(s)).toBe(false);
      expect(canConnect(run(s, { type: "LIST_OK", list: list() }))).toBe(false);
      expect(reducer(s, { type: "GO_CONNECT" }).phase).toBe("review");
      expect(reducer(s, { type: "ROOT_RETRY" }).rootCheck.status).toBe("failed");
      expect(connectBlockReason(s)).toMatch(/not configured with a trusted list source/);
      expect(reducer(s, { type: "ROOT_OK", published: published() }).rootCheck.status).toBe("failed");
    }
  });
  it("shouldReadRoot is only true while a read is actually wanted", () => {
    expect(shouldReadRoot(start())).toBe(true);
    expect(shouldReadRoot(confirmed())).toBe(false);
    const net = run(start(), { type: "ROOT_FAILED", reason: "network", message: "x" });
    expect(shouldReadRoot(net)).toBe(false);
    expect(shouldReadRoot(reducer(net, { type: "ROOT_RETRY" }))).toBe(true);
    expect(shouldReadRoot(run(start(), { type: "ROOT_OK", published: published({ revoked: true }) }))).toBe(false);
  });
  it("a root not published for the period fails closed, with no retry, and is not a hard stop", () => {
    const s = run(start(), { type: "ROOT_FAILED", reason: "not-published", message: "No list is published for this request's period." });
    expect(s.phase).toBe("review");
    expect(s.rootCheck).toMatchObject({ status: "failed", reason: "not-published" });
    expect(reducer(s, { type: "ROOT_RETRY" }).rootCheck.status).toBe("failed");
    expect(canConnect(run(s, { type: "LIST_OK", list: list() }))).toBe(false);
  });
});

describe("published count must match the downloaded list", () => {
  const counts = { published: 300000, downloaded: 299999 };
  it("root first, then list", () => {
    const s = run(start(), { type: "ROOT_OK", published: published() }, { type: "LIST_OK", list: list({ entries: 299999 }) });
    expect(s).toMatchObject({ phase: "hard-stop", hardStop: { cause: "list-mismatch", counts } });
  });
  it("list first, then root", () => {
    const s = run(start(), { type: "LIST_OK", list: list({ entries: 299999 }) }, { type: "ROOT_OK", published: published() });
    expect(s).toMatchObject({ phase: "hard-stop", hardStop: { cause: "list-mismatch", counts } });
  });
  it("is not applied until both are known, and equal counts pass in either order", () => {
    expect(run(start(), { type: "LIST_OK", list: list({ entries: 299999 }) }).phase).toBe("review");
    expect(run(start(), { type: "ROOT_OK", published: published() }).phase).toBe("review");
    expect(canConnect(run(start(), { type: "LIST_OK", list: list() }, { type: "ROOT_OK", published: published() }))).toBe(true);
  });
  it("still stops after the wallet is connected (a late root), and wipes it", () => {
    const s = run({ ...inLookup(), rootCheck: { status: "checking" } }, { type: "ROOT_OK", published: published({ memberCount: 5 }) });
    expect(s).toMatchObject({ phase: "hard-stop", address: null });
  });
});

describe("pure helpers (copy)", () => {
  it("parseAllowedOracles accepts valid pairs, any case, and drops malformed entries", () => {
    const a = "0x" + "aB".repeat(20);
    expect(parseAllowedOracles(`1:${a}, 31337:${a.toLowerCase()}`)).toEqual([
      { chainId: 1, oracle: a.toLowerCase() },
      { chainId: 31337, oracle: a.toLowerCase() },
    ]);
    for (const bad of [undefined, null, "", " ", ",", "junk", "1:0x12", `x:${a}`, `1:${a}00`, `:${a}`, `1;${a}`, `0:${a}`, `-1:${a}`, `1:${"ab".repeat(20)}`, `1.5:${a}`]) {
      expect(parseAllowedOracles(bad as string)).toEqual([]);
    }
    expect(parseAllowedOracles(`junk,1:${a}`)).toHaveLength(1);
    expect(isAllowedOracle(parseAllowedOracles(`1:${a}`), 1, a.toUpperCase().replace("0X", "0x"))).toBe(true);
    expect(isAllowedOracle(parseAllowedOracles(`1:${a}`), 2, a)).toBe(false);
  });
  it("streakPhrase pluralises", () => {
    expect(streakPhrase(1)).toBe("the last check");
    expect(streakPhrase(0)).toBe("the last check");
    expect(streakPhrase(2)).toBe("each of the last 2 checks");
    expect(streakPhrase(12)).toBe("each of the last 12 checks");
  });
  it("provenanceLine", () => {
    expect(provenanceLine(2)).toBe("Completeness and balances proven for the recorded block range");
    expect(provenanceLine(1)).toBe("Balances proven; completeness not proven");
    expect(provenanceLine(0)).toBe("Operator-asserted: not independently proven");
  });
  it("walletsMeet uses the eligible count wording", () => {
    expect(walletsMeet(5200)).toBe("about 5,200 wallets meet this request");
    expect(walletsMeet(14)).toBe("14 wallets meet this request");
    expect(walletsMeet(1)).toBe("1 wallet meets this request");
  });
});

describe("expiry", () => {
  const late = { type: "TICK", now: NOW + 600 } as const;
  const stages: [Phase, () => State][] = [
    ["review", start],
    ["connect", onConnect],
    ["lookup", inLookup],
    ["sign", onSign],
    ["proving", proving],
    ["done", done],
    [
      "small-group",
      () =>
        run(inLookup(), { type: "LIST_OK", list: list({ eligible: 14 }) }, { type: "LOOKUP_RESULT", membership: { found: true, qualifies: true } }),
    ],
    [
      "not-eligible",
      () => run(inLookup(), { type: "LIST_OK", list: list() }, { type: "LOOKUP_RESULT", membership: { found: false, qualifies: false } }),
    ],
  ];
  for (const [phase, make] of stages) {
    it(`expires from ${phase}`, () => {
      const s = make();
      expect(s.phase).toBe(phase);
      const e = reducer(s, late);
      expect(e.phase).toBe("expired");
      expect(e.address).toBeNull();
      expect(e.signature).toBeNull();
      expect(e.bundle).toBeNull();
      // and it is final
      expect(reducer(e, { type: "GO_CONNECT" }).phase).toBe("expired");
      expect(reducer(e, { type: "SENT" }).phase).toBe("expired");
    });
    it(`does not expire from ${phase} before the deadline`, () => {
      expect(reducer(make(), { type: "TICK", now: NOW + 599 }).phase).toBe(phase);
    });
  }
  it("does not expire after the proof was sent", () => {
    const s = reducer(done(), { type: "SENT" });
    expect(s.phase).toBe("sent");
    expect(reducer(s, late).phase).toBe("sent");
  });
  it("does not expire once stopped", () => {
    const s = run(
      inLookup(),
      { type: "LIST_OK", list: list({ eligible: 14 }) },
      { type: "LOOKUP_RESULT", membership: { found: true, qualifies: true } },
      { type: "SMALL_STOP" },
    );
    expect(s.phase).toBe("stopped");
    expect(reducer(s, late).phase).toBe("stopped");
  });
});

describe("lookup, eligibility and small group", () => {
  it("not found goes to not-eligible and Try another returns to connect", () => {
    const s = run(inLookup(), { type: "LIST_OK", list: list() }, { type: "LOOKUP_RESULT", membership: { found: false, qualifies: false } });
    expect(s.phase).toBe("not-eligible");
    const c = reducer(s, { type: "TRY_ANOTHER" });
    expect(c.phase).toBe("connect");
    expect(c.address).toBeNull();
  });
  it("found but below the streak is not eligible", () => {
    const s = run(inLookup(), { type: "LIST_OK", list: list() }, { type: "LOOKUP_RESULT", membership: { found: true, streak: 1, qualifies: false } });
    expect(s.phase).toBe("not-eligible");
  });
  it("waits for the list: a lookup result before the list is ready is ignored", () => {
    const s = reducer({ ...inLookup(), listCheck: { status: "loading" } }, { type: "LOOKUP_RESULT", membership: { found: true, qualifies: true } });
    expect(s.phase).toBe("lookup");
  });
  it("a failed lookup returns to connect with a message", () => {
    const s = run(inLookup(), { type: "LOOKUP_FAILED", message: "no" });
    expect(s).toMatchObject({ phase: "connect", address: null, connectError: "no" });
  });
  it("eligible set at or above the minimum goes straight to sign", () => {
    const s = run(inLookup(), { type: "LIST_OK", list: list({ eligible: MIN_ANONYMITY }) }, { type: "LOOKUP_RESULT", membership: { found: true, qualifies: true } });
    expect(s.phase).toBe("sign");
  });
  const small = () =>
    run(inLookup(), { type: "LIST_OK", list: list({ eligible: MIN_ANONYMITY - 1 }) }, { type: "LOOKUP_RESULT", membership: { found: true, qualifies: true } });
  it("below the minimum shows small-group first", () => {
    expect(small().phase).toBe("small-group");
    expect(reducer(small(), { type: "SIGN_START" }).signing).toBe(false);
  });
  it("Stop here ends the flow quietly and wipes the wallet", () => {
    const s = reducer(small(), { type: "SMALL_STOP" });
    expect(s).toMatchObject({ phase: "stopped", address: null });
    expect(reducer(s, { type: "SMALL_CONTINUE" }).phase).toBe("stopped");
  });
  it("Continue anyway goes to sign", () => {
    expect(reducer(small(), { type: "SMALL_CONTINUE" }).phase).toBe("sign");
  });
});

describe("sign and prove", () => {
  it("a rejected signature stays on sign and can be retried", () => {
    const s = run(onSign(), { type: "SIGN_START" });
    expect(s.signing).toBe(true);
    const r = reducer(s, { type: "SIGN_REJECTED", message: "declined" });
    expect(r).toMatchObject({ phase: "sign", signing: false, signError: "declined" });
    expect(reducer(r, { type: "SIGN_START" })).toMatchObject({ signing: true, signError: null });
  });
  it("a signature is only accepted after sign was started", () => {
    expect(reducer(onSign(), { type: "SIGNED", signature: SIG }).phase).toBe("sign");
  });
  it("Use a different wallet returns to connect", () => {
    expect(reducer(onSign(), { type: "TRY_ANOTHER" }).phase).toBe("connect");
  });
  it("signing moves to proving", () => {
    const s = proving();
    expect(s).toMatchObject({ phase: "proving", signature: SIG, proveAttempt: 1 });
  });
  it("stage events drive the rows", () => {
    let s = proving();
    expect(proveRows(s.stages).rows).toEqual(["done", "active", "pending", "pending"]);
    s = run(s, { type: "PROVE_STAGE", stage: "locate", state: "start" }, { type: "PROVE_STAGE", stage: "locate", state: "done" }, { type: "PROVE_STAGE", stage: "witness", state: "start" });
    expect(proveRows(s.stages).rows).toEqual(["done", "done", "active", "pending"]);
    s = run(s, { type: "PROVE_STAGE", stage: "witness", state: "done" }, { type: "PROVE_STAGE", stage: "prove", state: "start" });
    expect(proveRows(s.stages).rows[2]).toBe("active");
    s = run(s, { type: "PROVE_STAGE", stage: "prove", state: "done" }, { type: "PROVE_STAGE", stage: "check", state: "start" });
    expect(proveRows(s.stages).rows).toEqual(["done", "done", "done", "active"]);
    expect(proveRows({ locate: "done", witness: "done", prove: "done", check: "done" }).percent).toBe(100);
  });
  it("an error keeps the phase and Try again re-runs", () => {
    const f = reducer(proving(), { type: "PROVE_FAILED", message: "boom" });
    expect(f).toMatchObject({ phase: "proving", proveError: "boom" });
    const r = reducer(f, { type: "PROVE_RETRY" });
    expect(r).toMatchObject({ proveError: null, proveAttempt: 2 });
  });
  it("NotEligibleError sends to not-eligible", () => {
    expect(reducer(proving(), { type: "PROVE_NOT_ELIGIBLE" })).toMatchObject({ phase: "not-eligible", signature: null });
  });
  it("done holds the bundle and drops the signature", () => {
    expect(done()).toMatchObject({ phase: "done", bundle, signature: null });
  });
  it("sending wipes the proof", () => {
    expect(reducer(done(), { type: "SENT" })).toMatchObject({ phase: "sent", bundle: null });
  });
  it("terminal check", () => {
    expect(isTerminal("hard-stop") && isTerminal("expired") && !isTerminal("done")).toBe(true);
  });
});

describe("send url", () => {
  const decode = (frag: string) =>
    JSON.parse(Buffer.from(frag.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8"));
  it("puts base64url(JSON) in the fragment", () => {
    const u = buildSendUrl("https://bank.example/return?x=1", bundle)!;
    expect(u.startsWith("https://bank.example/return?x=1#proof=")).toBe(true);
    const frag = u.split("#proof=")[1]!;
    expect(frag).toMatch(/^[A-Za-z0-9_-]+$/);
    expect(decode(frag)).toEqual(bundle);
  });
  it("replaces an existing fragment and allows http", () => {
    const u = buildSendUrl("http://localhost:3000/cb#old", bundle)!;
    expect(u.startsWith("http://localhost:3000/cb#proof=")).toBe(true);
    expect(u).not.toContain("old");
  });
  it("refuses non-http(s) schemes and junk", () => {
    for (const bad of ["javascript:alert(1)", "JaVaScRiPt:alert(1)", "data:text/html,x", "file:///etc/passwd", "ftp://x.example/", "blob:https://x/y", "//evil.example", "/relative", "", "not a url"]) {
      expect(buildSendUrl(bad, bundle)).toBeNull();
      expect(safeReturnUrl(bad)).toBeNull();
      expect(sendHost(bad)).toBeNull();
    }
  });
  it("shows the destination host", () => {
    expect(sendHost("https://bank.example:8443/a")).toBe("bank.example:8443");
  });
});

describe("formatting", () => {
  it("humanAction", () => {
    expect(humanAction("card-tier:gold")).toBe("Gold card tier");
    expect(humanAction("whatever")).toBe("whatever");
    expect(humanAction("<b>x</b>:y")).toBe("<b>x</b>:y");
  });
  it("formatCountdown", () => {
    expect(formatCountdown(580)).toBe("9 min 40 s");
    expect(formatCountdown(40)).toBe("40 s");
    expect(formatCountdown(-3)).toBe("0 s");
  });
});
