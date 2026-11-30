#!/usr/bin/env node
// A guided walkthrough of the signed-list flow, one role at a time, on one
// machine: publisher, bank staff, customer. Protocol simulation.
//
// Unlike run.mjs --signed --wallet, the list is built from REAL balances: the
// publisher tool reads each candidate's balance from a chain node.
//
// Usage: node web-prover/dev/walkthrough.mjs --wallet <0x address>
//          [--rpc-url <url>] [--chain-id <n>] [--token <0x address>]
//          [--threshold <smallest units>] [--candidates <file>] [--no-prompt]
//   --wallet      the wallet you will sign with. An address, never a key.
//   --rpc-url     the chain node balances are read from. It sees every address
//                 looked up, yours included. Default: a public Ethereum node.
//   --chain-id    default 1. The node must be on this chain, and your wallet
//                 must know it.
//   --token       an ERC-20 contract; leave out for the chain's own coin (ETH).
//   --threshold   the minimum balance, in the asset's smallest unit.
//                 Default 1000000000000000 (0.001 ETH).
//   --candidates  the other addresses to look up (default: walkthrough-candidates.txt).
//   --no-prompt   never wait for Enter: move on when the step is seen to be done.
//   --dev-key     automated runs only: the bank page's ?dev=1 may sign with the
//                 fixture's development key instead of a wallet extension.
//                 --wallet must then be that key's address.
import { spawn, execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, openSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import readline from "node:readline";
import {
  DEV_DIR, WEB_PROVER, REPO, RUN_DIR, PORTS, RELYING_PARTY, ACTION, BIN, DEFAULT_FIXTURE,
  PUBLISHER_KEY_FILE, LIST_LOG_FILE, SIGNED_LIST_FILE, portOpen, requireBinaries,
} from "./common.mjs";

const DEFAULT_RPC = "https://ethereum-rpc.publicnode.com";
const CONSOLE_PORT = 5194;
const WEB = path.join(REPO, "web");
const LOG_FILE = path.join(RUN_DIR, "walkthrough.log");
const CANDIDATES_FILE = path.join(RUN_DIR, "walkthrough-candidates.txt");
const POLICY_FILE = path.join(RUN_DIR, "policy.json");

const args = process.argv.slice(2);
const val = (name, dflt = null) => { const i = args.indexOf(name); return i >= 0 ? args[i + 1] : dflt; };
const noPrompt = args.includes("--no-prompt");
const wallet = (val("--wallet") || "").toLowerCase();
const rpcUrl = val("--rpc-url", DEFAULT_RPC);
const chainId = Number(val("--chain-id", "1"));
const token = (val("--token", "0x" + "00".repeat(20))).toLowerCase();
const threshold = val("--threshold", "1000000000000000");
const candidatesIn = path.resolve(val("--candidates", path.join(DEV_DIR, "walkthrough-candidates.txt")));
const native = /^0x0{40}$/.test(token);

const children = [];
let stopping = false;
async function stopAll() {
  stopping = true;
  for (const c of children) if (c.exitCode === null) c.kill("SIGTERM");
  const deadline = Date.now() + 4000;
  while (children.some((c) => c.exitCode === null && c.signalCode === null) && Date.now() < deadline) await sleep(100);
  for (const c of children) if (c.exitCode === null && c.signalCode === null) c.kill("SIGKILL");
}
async function quit(code, message) {
  if (message) console.error(`\n${message}`);
  await stopAll();
  process.exit(code);
}
process.on("SIGINT", () => quit(0, "Stopped."));
process.on("SIGTERM", () => quit(0));

// Vite listens on "localhost", which may be IPv6 only.
const listening = async (port) => (await portOpen(port)) || (await portOpen(port, "::1"));
async function waitForPort(port, label, timeoutMs, child) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (child.exitCode !== null) throw new Error(`${label} stopped early. See ${rel(LOG_FILE)}.`);
    if (await listening(port)) return;
    await sleep(200);
  }
  throw new Error(`${label} did not come up on port ${port}. See ${rel(LOG_FILE)}.`);
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const rule = () => console.log("\n" + "─".repeat(72));
const role = (n, who, what) => { rule(); console.log(`Step ${n} of 6 · You are ${who}\n${what}\n`); };
const rel = (p) => path.relative(REPO, p);

const rl = noPrompt ? null : readline.createInterface({ input: process.stdin, output: process.stdout });
// At a prompt, readline takes Ctrl-C for itself: stop everything from here too.
if (rl) {
  rl.on("SIGINT", () => quit(0, "Stopped."));
  rl.on("close", () => { if (!stopping) quit(0, "Stopped."); });
}
/** Wait for Enter, or until `done()` is true, whichever comes first. */
async function pause(prompt, done = null) {
  let pressed = false;
  if (rl) rl.question(`${prompt} `, () => { pressed = true; });
  else if (!done) return;
  else console.log(prompt);
  while (!pressed) {
    if (done && (await done().catch(() => false))) {
      if (rl) { rl.write("\n"); await sleep(50); }
      return true;
    }
    await sleep(700);
  }
  return false;
}

async function rpc(method, params = []) {
  const res = await fetch(rpcUrl, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
  const body = await res.json();
  if (body.error) throw new Error(`${method}: ${JSON.stringify(body.error)}`);
  return body.result;
}

/** Run a publisher command, showing it and what it printed. */
function publish(...a) {
  console.log(`  $ zkpof-publish ${a.map((x) => (path.isAbsolute(x) ? rel(x) : x)).join(" ")}`);
  let out;
  try {
    out = execFileSync(BIN.publish, a, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
  } catch (e) {
    throw new Error(`the publisher tool failed: ${(e.stderr || e.message).trim()}`);
  }
  console.log(out.trimEnd().split("\n").map((l) => `    ${l}`).join("\n"));
  return out;
}

function start(name, cmd, cmdArgs, opts = {}) {
  const fd = openSync(LOG_FILE, "a");
  const child = spawn(cmd, cmdArgs, { cwd: REPO, stdio: ["ignore", fd, fd], ...opts });
  children.push(child);
  child.on("exit", (code) => { if (!stopping) quit(1, `${name} stopped unexpectedly (code ${code}). See ${rel(LOG_FILE)}.`); });
  return child;
}

async function main() {
  // ── Before anything is made ────────────────────────────────────────────
  if (!/^0x[0-9a-f]{40}$/.test(wallet)) throw new Error("--wallet <0x address> is needed: the wallet you will sign with. An address, never a key.");
  if (!/^0x[0-9a-f]{40}$/.test(token)) throw new Error("--token must be a 0x contract address");
  if (!/^[0-9]+$/.test(threshold) || BigInt(threshold) === 0n) throw new Error("--threshold must be a positive whole number, in the asset's smallest unit");
  if (!(Number.isSafeInteger(chainId) && chainId > 0)) throw new Error("--chain-id must be a positive number");
  requireBinaries(["verifier", "publish"]);
  for (const [dir, what] of [[WEB_PROVER, "prover page"], [WEB, "staff console"]]) {
    if (!existsSync(path.join(dir, "node_modules/.bin/vite"))) throw new Error(`the ${what}'s packages are not installed. Run: npm --prefix ${rel(dir)} install`);
  }
  if (!existsSync(candidatesIn)) throw new Error(`no candidates file at ${candidatesIn}`);
  for (const [name, port] of [["verifier", PORTS.verifier], ["bank page", PORTS.bank], ["prover page", PORTS.prover], ["staff console", CONSOLE_PORT]]) {
    if (await listening(port)) throw new Error(`port ${port} (${name}) is already in use. Stop whatever is using it first.`);
  }

  const node = new URL(rpcUrl).host;
  const asset = native ? "the chain's own coin" : `token ${token}`;
  console.log(`
Guided walkthrough: publisher, bank staff, customer. Protocol simulation.

  Wallet you will sign with:  ${wallet}
  Chain:                      ${chainId}
  Minimum balance:            ${threshold} smallest units of ${asset}
  Balances are read from:     ${node}

That node will see every address looked up, including yours.
Nothing is sent anywhere else, and no transaction is made.`);
  await pause("\nPress Enter to begin (Ctrl-C stops at any time).");

  const got = Number(await rpc("eth_chainId"));
  if (got !== chainId) throw new Error(`the node at ${node} is chain ${got}, not ${chainId}`);
  // A few blocks behind the newest, so the node is sure to have it.
  const block = Number(await rpc("eth_blockNumber")) - 3;

  mkdirSync(RUN_DIR, { recursive: true });
  for (const f of [PUBLISHER_KEY_FILE, LIST_LOG_FILE, SIGNED_LIST_FILE, LOG_FILE, path.join(RUN_DIR, "signed.json")]) if (existsSync(f)) rmSync(f);
  const sqlite = path.join(RUN_DIR, "verifier.sqlite");
  for (const s of ["", "-wal", "-shm", "-journal"]) if (existsSync(sqlite + s)) rmSync(sqlite + s);

  // ── 1. Publisher ───────────────────────────────────────────────────────
  role(1, "the PUBLISHER", `The publisher decides the rule, looks up balances, and signs the list of
wallets that pass. It has no screen: it is a command-line tool. Each command
is shown as it runs.`);
  console.log("Make the publisher's key:");
  const publisher = /0x[0-9a-f]{40}/.exec(publish("keygen", "--key-file", PUBLISHER_KEY_FILE))[0];

  const policyId = "0x" + randomBytes(32).toString("hex");
  const epochLength = 5;
  writeFileSync(POLICY_FILE, JSON.stringify({
    policyId, thresholdWei: threshold, tokenAddress: token, chainId,
    // Short checks (about a minute of blocks) so a new list can follow soon.
    epochLengthBlocks: epochLength, maxBlockAge: 256, rootTTLBlocks: 50400,
    scope: "walkthrough", trustedMode: true, startBlock: block - epochLength, version: 1,
  }, null, 2) + "\n");
  const signer = ["--log", LIST_LOG_FILE, "--key-file", PUBLISHER_KEY_FILE, "--chain-id", String(chainId)];
  console.log(`\nSign the rule ("at least ${threshold} of ${asset}") into the log:`);
  const fingerprint = /fingerprint (0x[0-9a-f]{64})/.exec(publish("policy", ...signer, "--policy-file", POLICY_FILE))[1];

  writeFileSync(CANDIDATES_FILE, `${wallet} the wallet being tried\n${readFileSync(candidatesIn, "utf8")}`);
  console.log(`\nLook up every candidate's balance at block ${block} (this asks ${node}):`);
  const built = publish("build-list", "--log", LIST_LOG_FILE, "--publisher", publisher, "--chain-id", String(chainId),
    "--policy-id", policyId, "--rpc-url", rpcUrl, "--block", String(block), "--candidates", CANDIDATES_FILE, "--out", SIGNED_LIST_FILE);
  const [, epoch, onList] = /check (\d+) at block \d+: (\d+) of/.exec(built);
  const mine = new RegExp(`${wallet} holds (\\S+): (on the list|below the minimum)`).exec(built);
  if (!mine || mine[2] !== "on the list") {
    throw new Error(`Your wallet holds ${mine ? mine[1] : "an unknown amount"}, below the minimum of ${threshold}, so it is not on the list.
That is the real answer from the chain: this wallet could not make a proof.
To go on, use a wallet that holds enough, or lower the minimum with --threshold.`);
  }
  if (Number(onList) < 3) console.log(`\n  Note: only ${onList} wallet(s) are on this list. A proof says "one of these", so a list this short hides almost nothing.`);
  console.log("\nSign that list into the log, good for one day:");
  publish("list", ...signer, "--list-file", SIGNED_LIST_FILE, "--valid-for-secs", "86400", "--block", String(block));
  console.log(`
What just happened: your wallet's real balance was read and it passed, with
${Number(onList) - 1} other(s). The list is the publisher's word. Nothing proves the balances
to anyone else, and the bank will only ever learn "someone on this list".`);
  await pause("\nPress Enter to start the bank's services.");

  // ── Services ───────────────────────────────────────────────────────────
  const staffToken = process.env.ZKPOF_MODEA_STAFF_TOKEN || randomBytes(24).toString("hex");
  const configFile = path.join(RUN_DIR, "verifier-config.json");
  writeFileSync(configFile, JSON.stringify({
    relying_party: RELYING_PARTY, chain_id: chainId, oracle: publisher, sqlite_path: sqlite,
    bind: `127.0.0.1:${PORTS.verifier}`, list_source: "signed_log", log_file: LIST_LOG_FILE,
    request_ttl_secs: 600,
    // No requirements here: bank staff add the first one in the console.
    tiers: [],
  }, null, 2) + "\n");
  const logUrl = `http://127.0.0.1:${PORTS.bank}/log.jsonl`;
  console.log(`Starting the verifier, bank page, prover page and staff console (output goes to ${rel(LOG_FILE)}) …`);
  const verifier = start("verifier", BIN.verifier, [configFile], { env: { ...process.env, ZKPOF_MODEA_STAFF_TOKEN: staffToken } });
  const bank = start("bank page", process.execPath, [path.join(DEV_DIR, "bank.mjs"), "--fixture", DEFAULT_FIXTURE, "--list", SIGNED_LIST_FILE, ...(args.includes("--dev-key") ? [] : ["--no-dev-key"])]);
  const vite = (dir) => path.join(dir, "node_modules/.bin/vite");
  const prover = start("prover page", vite(WEB_PROVER), [], { cwd: WEB_PROVER, env: { ...process.env, VITE_ALLOWED_PUBLISHERS: `${chainId}:${publisher}=${logUrl}` } });
  const staffConsole = start("staff console", vite(WEB), ["--port", String(CONSOLE_PORT), "--strictPort"], { cwd: WEB, env: { ...process.env, VITE_ENABLE_BANK_CONSOLE: "1" } });
  await waitForPort(PORTS.verifier, "verifier", 30000, verifier);
  await waitForPort(PORTS.bank, "bank page", 15000, bank);
  await waitForPort(PORTS.prover, "prover page", 60000, prover);
  await waitForPort(CONSOLE_PORT, "staff console", 60000, staffConsole);

  const staff = async (p) => {
    const res = await fetch(`http://127.0.0.1:${PORTS.verifier}/staff/v1/${p}`, { headers: { authorization: `Bearer ${staffToken}` } });
    if (!res.ok) throw new Error(`staff API ${p}: ${res.status}`);
    return res.json();
  };
  const checks = async (status) => (await staff("checks?limit=50")).checks.filter((c) => c.status === status).length;
  const consoleUrl = `http://localhost:${CONSOLE_PORT}/console/bank`;
  const bankUrl = `http://127.0.0.1:${PORTS.bank}/`;

  // ── 2. Staff ───────────────────────────────────────────────────────────
  role(2, "BANK STAFF", `The bank decides what a customer must show. Right now it asks for nothing,
so the bank page cannot offer anything yet.`);
  console.log(`  1. Open  ${consoleUrl}
  2. Sign in with this run's staff token:
       ${staffToken}
  3. Press "New requirement" and fill it in:
       Name                 anything, for example  Gold card
       Code                 ${ACTION}        (exactly: the bank page asks for this)
       Policy               the only one listed  (${policyId.slice(0, 10)}…)
       Evidence accepted    "Also accept the publisher's word"
       Checks in a row      1
  4. Save it.

The console shows the policy the publisher just signed. A stricter evidence
choice cannot be met: a signed list is only ever the publisher's word.`);
  const added = await pause("\nWaiting for the requirement to appear (or press Enter to go on) …",
    async () => (await staff("requirements")).requirements.some((r) => r.action === ACTION));
  if (added) console.log(`  The requirement "${ACTION}" is in place.`);

  // ── 3. Customer ────────────────────────────────────────────────────────
  role(3, "the CUSTOMER", `You want the gold card. The bank asks you to prove you qualify, without
telling it your wallet or your balance.`);
  console.log(`  1. Open  ${bankUrl}   in the browser that has your wallet (MetaMask, Rabby).
  2. Press "Prove you qualify". You are sent to the prover page.
  3. Pick your wallet and sign the bank's request. The wallet labels the
     publisher's address "verifyingContract"; it is not a contract.
     The page will warn that only a few wallets are on the list. That is true
     of this walkthrough's short list; continue anyway.
  4. Wait while the proof is made in your browser (about half a minute, and it
     needs a few GB of memory). The request lasts ten minutes.
  5. Send the proof. You are taken back to the bank, which should say "Confirmed".

Your wallet must be an ordinary key wallet. A smart-contract wallet cannot be used.`);
  const before = await checks("confirmed").catch(() => 0);
  const confirmed = await pause("\nWaiting for the bank to confirm a proof (or press Enter to go on) …", async () => (await checks("confirmed")) > before);
  if (confirmed) console.log("  The bank confirmed a proof.");

  // ── 4. Staff ───────────────────────────────────────────────────────────
  role(4, "BANK STAFF", "See what the bank learned from that.");
  console.log(`  1. Open  ${consoleUrl}/checks
  2. Open the newest check and read each stage it passed.

Look for what is NOT there: no wallet address and no balance. The bank knows
this account showed a valid proof against the publisher's list, and nothing more.`);
  await pause("\nPress Enter when you have looked.");

  // ── 5. Publisher ───────────────────────────────────────────────────────
  role(5, "the PUBLISHER", "The publisher takes the list back, as it would if the list were wrong.");
  await pause("Press Enter to withdraw the list.");
  publish("withdraw", ...signer, "--policy-id", policyId, "--epoch", epoch);
  console.log("\nThe log, as anyone can check it:");
  publish("show", "--log", LIST_LOG_FILE, "--publisher", publisher, "--chain-id", String(chainId));

  // ── 6. Customer ────────────────────────────────────────────────────────
  role(6, "the CUSTOMER", "Try for the card again, now that the list is withdrawn.");
  console.log(`  1. Open  ${bankUrl}  again and press "Prove you qualify".
  2. The bank should refuse straight away: "The list of qualifying wallets was withdrawn."

The confirmation you already hold is kept. A withdrawal stops new proofs; it
does not undo one the bank already accepted.`);
  await pause("\nPress Enter when you have seen it.");

  rule();
  console.log(`That is the whole flow.
  Publisher's log:   ${rel(LIST_LOG_FILE)}
  The list file:     ${rel(SIGNED_LIST_FILE)}
  Service output:    ${rel(LOG_FILE)}
Everything is still running so you can look around.`);
  if (rl) {
    await pause("\nPress Enter to stop everything.");
    await quit(0, "Stopped.");
  }
  console.log("Stop it with Ctrl-C.");
}

main().catch((e) => quit(1, String(e.message || e)));
