#!/usr/bin/env node
// Starts the verifier (after setup), the mock RPC and the Demo Bank server.
// Usage: node web-prover/dev/run.mjs [--fixture <dir>] [--fresh] [--wrong-root|--revoked|--wrong-chain]
// Does NOT start the prover's vite server; the command is printed.
import path from "node:path";
import { setup } from "./setup.mjs";
import {
  DEV_DIR, PORTS, BIN, startChild, waitForPort, stopAll, installSignalHandlers, requireBinaries, fixtureDirFromArgs,
} from "./common.mjs";
import * as common from "./common.mjs";
const isShuttingDown = () => common.shuttingDown;

const args = process.argv.slice(2);
const fixtureDir = fixtureDirFromArgs(args);
requireBinaries(["verifier"]);
installSignalHandlers();

const { configFile } = setup({ fixtureDir, fresh: args.includes("--fresh") });
const modeArgs = args.filter((a) => ["--wrong-root", "--revoked", "--wrong-chain"].includes(a));
const fix = ["--fixture", fixtureDir];

try {
  const rpc = startChild("rpc", process.execPath, [path.join(DEV_DIR, "mock-rpc.mjs"), ...fix, ...modeArgs]);
  const verifier = startChild("verifier", BIN.verifier, [configFile]);
  const bank = startChild("bank", process.execPath, [path.join(DEV_DIR, "bank.mjs"), ...fix]);
  await waitForPort(PORTS.rpc, "mock RPC", 15000, rpc);
  await waitForPort(PORTS.verifier, "verifier", 30000, verifier);
  await waitForPort(PORTS.bank, "bank", 15000, bank);
  for (const c of [rpc, verifier, bank]) c.on("exit", (code) => { if (isShuttingDown()) return; console.log(`a child exited (code ${code}); shutting down`); stopAll().then(() => process.exit(1)); });
} catch (e) {
  console.error(String(e.message || e));
  await stopAll();
  process.exit(1);
}

const fixtureRequest = JSON.parse(
  (await import("node:fs")).readFileSync(`${fixtureDir}/request.json`, "utf8"),
);
const allowedOracles = `${fixtureRequest.chainId}:${fixtureRequest.oracle}`;

console.log(`
Harness is up.
  Demo Bank:   http://127.0.0.1:${PORTS.bank}/          (add ?dev=1 to pass the fixture's development key to the prover)
  Verifier:    http://127.0.0.1:${PORTS.verifier}/       (reached through the bank's /v1/* proxy)
  Mock RPC:    http://127.0.0.1:${PORTS.rpc}/

Start the prover dev server in another terminal (cd web-prover):
  VITE_RPC_URL=http://127.0.0.1:${PORTS.rpc} VITE_ALLOWED_ORACLES=${allowedOracles} npm run dev
  (vite is pinned to port ${PORTS.prover}; without both variables the page refuses to let a wallet connect)
Then open http://127.0.0.1:${PORTS.bank}/?dev=1 and press the Gold tier button.
Ctrl-C stops everything.
`);
