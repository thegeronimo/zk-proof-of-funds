#!/usr/bin/env node
// Starts the verifier (after setup), the mock RPC and the Demo Bank server.
// Usage: node web-prover/dev/run.mjs [--fixture <dir>] [--fresh] [--wrong-root|--revoked|--wrong-chain]
//        node web-prover/dev/run.mjs --signed [--fixture <dir>] [--fresh] [--wallet <0x address>] [--chain-id <n>]
//   --signed  the version with no contract: a publisher-signed list log instead of
//             the mock RPC. The bank serves the log at /log.jsonl.
// Does NOT start the prover's vite server; the command is printed.
import path from "node:path";
import { randomBytes } from "node:crypto";
import { setup, signedArgs } from "./setup.mjs";
import {
  DEV_DIR, PORTS, BIN, startChild, waitForPort, stopAll, installSignalHandlers, requireBinaries, fixtureDirFromArgs,
} from "./common.mjs";
import * as common from "./common.mjs";
const isShuttingDown = () => common.shuttingDown;

const args = process.argv.slice(2);
const fixtureDir = fixtureDirFromArgs(args);
const signed = args.includes("--signed");
requireBinaries(signed ? ["verifier", "publish"] : ["verifier"]);
installSignalHandlers();

const { configFile, signed: signedState } = setup({ fixtureDir, fresh: args.includes("--fresh"), signed, ...signedArgs(args) });
const modeArgs = args.filter((a) => ["--wrong-root", "--revoked", "--wrong-chain"].includes(a));
const fix = ["--fixture", fixtureDir];
// The verifier mounts its staff routes (for the bank console in web/) only
// when it has a staff token. A fresh one per run unless the caller sets it.
const staffToken = process.env.ZKPOF_MODEA_STAFF_TOKEN || randomBytes(24).toString("hex");

try {
  // Signed mode has no chain to read, so no RPC stand-in is started.
  const rpc = signed ? null : startChild("rpc", process.execPath, [path.join(DEV_DIR, "mock-rpc.mjs"), ...fix, ...modeArgs]);
  const verifier = startChild("verifier", BIN.verifier, [configFile], { env: { ...process.env, ZKPOF_MODEA_STAFF_TOKEN: staffToken } });
  const bank = startChild("bank", process.execPath, [path.join(DEV_DIR, "bank.mjs"), ...fix, ...(signed ? ["--list", common.SIGNED_LIST_FILE] : [])]);
  if (rpc) await waitForPort(PORTS.rpc, "mock RPC", 15000, rpc);
  await waitForPort(PORTS.verifier, "verifier", 30000, verifier);
  await waitForPort(PORTS.bank, "bank", 15000, bank);
  for (const c of [rpc, verifier, bank].filter(Boolean)) c.on("exit", (code) => { if (isShuttingDown()) return; console.log(`a child exited (code ${code}); shutting down`); stopAll().then(() => process.exit(1)); });
} catch (e) {
  console.error(String(e.message || e));
  await stopAll();
  process.exit(1);
}

const fixtureRequest = JSON.parse(
  (await import("node:fs")).readFileSync(`${fixtureDir}/request.json`, "utf8"),
);
const allowedOracles = `${fixtureRequest.chainId}:${fixtureRequest.oracle}`;

const logUrl = `http://127.0.0.1:${PORTS.bank}/log.jsonl`;
const signer = signedState && `--log ${common.LIST_LOG_FILE} --key-file ${common.PUBLISHER_KEY_FILE} --chain-id ${signedState.chainId}`;
console.log(signed ? `
Harness is up (signed lists: no contract, no RPC).
  Demo Bank:   http://127.0.0.1:${PORTS.bank}/          (add ?dev=1 to pass the fixture's development key to the prover)
  Verifier:    http://127.0.0.1:${PORTS.verifier}/       (reached through the bank's /v1/* proxy)
  Signed log:  ${logUrl}
  Publisher:   ${signedState.publisher}   (a key made for this run)
  Chain:       ${signedState.chainId}${signedState.wallet ? `
  Real wallet: ${signedState.wallet} was put on the list (no balance was read). Open the bank page
               WITHOUT ?dev=1, in a browser that has that wallet's extension.` : ""}

Start the prover dev server in another terminal (cd web-prover):
  VITE_ALLOWED_PUBLISHERS=${signedState.chainId}:${signedState.publisher}=${logUrl} npm run dev
  (vite is pinned to port ${PORTS.prover}; without the variable the page refuses to let a wallet connect)
To withdraw the list while it runs:
  ${BIN.publish} withdraw ${signer} --policy-id ${signedState.policyId} --epoch ${signedState.epoch}
Then open http://127.0.0.1:${PORTS.bank}/${signedState.wallet ? "" : "?dev=1"} and press "Prove you qualify".

Bank staff console (cd web):
  VITE_ENABLE_BANK_CONSOLE=1 npm run dev        then open /console/bank
  Staff token for this run: ${staffToken}
Ctrl-C stops everything.
` : `
Harness is up.
  Demo Bank:   http://127.0.0.1:${PORTS.bank}/          (add ?dev=1 to pass the fixture's development key to the prover)
  Verifier:    http://127.0.0.1:${PORTS.verifier}/       (reached through the bank's /v1/* proxy)
  Mock RPC:    http://127.0.0.1:${PORTS.rpc}/

Start the prover dev server in another terminal (cd web-prover):
  VITE_RPC_URL=http://127.0.0.1:${PORTS.rpc} VITE_ALLOWED_ORACLES=${allowedOracles} npm run dev
  (vite is pinned to port ${PORTS.prover}; without both variables the page refuses to let a wallet connect)
Then open http://127.0.0.1:${PORTS.bank}/?dev=1 and press "Prove you qualify".

Bank staff console (cd web):
  VITE_ENABLE_BANK_CONSOLE=1 npm run dev        then open /console/bank
  Staff token for this run: ${staffToken}
Ctrl-C stops everything.
`);
