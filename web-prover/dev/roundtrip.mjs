#!/usr/bin/env node
// Headless round trip: bank issues -> native prover proves -> bank verifies -> grant; replay rejected.
// Usage: node web-prover/dev/roundtrip.mjs [--fixture <dir>] [--wrong-root]
//   --wrong-root  the mock RPC publishes a different root; passes iff the prover refuses.
import { mkdirSync, writeFileSync, readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import path from "node:path";
import { setup } from "./setup.mjs";
import {
  DEV_DIR, RUN_DIR, PORTS, BIN, ACTION, startChild, waitForPort, stopAll, installSignalHandlers, requireBinaries,
  fixtureDirFromArgs, b64url,
} from "./common.mjs";

const args = process.argv.slice(2);
const wrongRoot = args.includes("--wrong-root");
const fixtureDir = fixtureDirFromArgs(args);
const bankBase = `http://127.0.0.1:${PORTS.bank}`;
let failures = 0;
const check = (ok, msg) => { console.log(`${ok ? "PASS" : "FAIL"}: ${msg}`); if (!ok) failures++; return ok; };

installSignalHandlers();
try {
  requireBinaries(["verifier", "prove"]);
  const { configFile, fixture } = setup({ fixtureDir, fresh: true });
  const fix = ["--fixture", fixtureDir];
  const rpc = startChild("rpc", process.execPath, [path.join(DEV_DIR, "mock-rpc.mjs"), ...fix, ...(wrongRoot ? ["--wrong-root"] : [])]);
  const verifier = startChild("verifier", BIN.verifier, [configFile]);
  const bank = startChild("bank", process.execPath, [path.join(DEV_DIR, "bank.mjs"), ...fix]);
  await waitForPort(PORTS.rpc, "mock RPC", 15000, rpc);
  await waitForPort(PORTS.verifier, "verifier", 30000, verifier);
  await waitForPort(PORTS.bank, "bank", 15000, bank);

  // Session cookie from the bank, as a browser would hold it.
  const home = await fetch(`${bankBase}/`);
  const cookie = (home.headers.get("set-cookie") || "").split(";")[0];
  check(cookie.startsWith("bank_session="), "bank set a session cookie");
  const call = (p, init = {}) => fetch(bankBase + p, { ...init, headers: { cookie, "content-type": "application/json", ...(init.headers || {}) } });

  // The browser must not be able to choose the account header.
  const spoof = await call("/v1/grants", { headers: { "x-account-id": "someone-else" } });
  check(spoof.status === 200 && (await spoof.json()).grants.length === 0, "x-account-id sent by the client is ignored (grants list is for the session account)");

  const issueRes = await call("/v1/requests", { method: "POST", body: JSON.stringify({ action: ACTION }) });
  const issued = await issueRes.json();
  if (!check(issueRes.ok && issued.request, `bank issued a request via proxy (HTTP ${issueRes.status}) challenge=${issued.request?.challenge?.slice(0, 12)}…`)) throw new Error(JSON.stringify(issued));
  mkdirSync(RUN_DIR, { recursive: true });
  const issueFile = path.join(RUN_DIR, "issue-response.json");
  const bundleFile = path.join(RUN_DIR, "bundle.json");
  writeFileSync(issueFile, JSON.stringify(issued, null, 2));

  console.log("\n-- native prover (this takes a while) --");
  const prove = spawnSync(BIN.prove, [
    "--request", issueFile,
    "--snapshot", `${bankBase}/snapshot.bin`,
    "--dev-key-file", fixture.devKeyPath,
    "--rpc-url", `http://127.0.0.1:${PORTS.rpc}`,
    "--expect-relying-party", "Demo Bank",
    "--cache-dir", path.join(RUN_DIR, "snapshot-cache"),
    "--min-anonymity", "1", "--yes", "--out", bundleFile,
  ], { cwd: path.resolve(DEV_DIR, "../.."), encoding: "utf8" });
  process.stdout.write((prove.stdout || "") + (prove.stderr || "").split("\n").map((l) => `[prove] ${l}`).join("\n") + "\n");

  if (wrongRoot) {
    check(prove.status !== 0, `native prover refused to prove against the wrong on-chain root (exit ${prove.status})`);
    check(/root/i.test(prove.stderr || ""), "refusal message mentions the root");
  } else {
    if (!check(prove.status === 0, `native prover produced a proof (exit ${prove.status})`)) throw new Error("prover failed");
    const bundleText = readFileSync(bundleFile, "utf8");
    const bundle = JSON.parse(bundleText);
    const compact = JSON.stringify(bundle);
    const frag = `#proof=${b64url(compact)}`;
    console.log(`fragment length: ${frag.length} characters (bundle JSON ${compact.length} bytes; proof ${(bundle.proof.length - 2) / 2} bytes)`);

    const sub = await call("/v1/proofs", { method: "POST", body: compact });
    const subBody = await sub.json();
    console.log(`first submission  -> HTTP ${sub.status} ${JSON.stringify(subBody)}`);
    check(sub.ok && subBody.grant && subBody.grant.action === ACTION, "grant received");

    const again = await call("/v1/proofs", { method: "POST", body: compact });
    const againBody = await again.json();
    console.log(`replayed bundle   -> HTTP ${again.status} ${JSON.stringify(againBody)}`);
    check(!again.ok && againBody.error?.code === "challenge_used", `replay rejected with code ${againBody.error?.code}`);

    const grants = await (await call("/v1/grants")).json();
    check(grants.grants.length === 1, `exactly one grant stored (${grants.grants.length})`);
  }
} catch (e) {
  console.error(`ERROR: ${e.message || e}`);
  failures++;
} finally {
  await stopAll();
}
console.log(failures ? `\nROUNDTRIP FAILED (${failures})` : "\nROUNDTRIP OK");
process.exit(failures ? 1 : 0);
