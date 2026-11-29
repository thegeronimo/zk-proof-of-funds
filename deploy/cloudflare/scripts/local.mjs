#!/usr/bin/env node
// The hosted layout, on this machine. Nothing is deployed and no Cloudflare
// account is used: the Workers run in Cloudflare's local runtime (`cf dev`)
// and R2 is a local stand-in.
//
//   node deploy/cloudflare/scripts/local.mjs prepare [--wallet <0x address>] [--chain-id <n>] [--fresh]
//       Makes a publisher key, signs a policy and a list, uploads the log and list
//       to the local stand-in for R2, writes the verifier's config and the bank
//       Worker's local secrets. Starts nothing. Prints what to start.
//   node deploy/cloudflare/scripts/local.mjs run [same flags]
//       prepare, then starts the lists Worker, the verifier, the bank Worker and
//       the console Worker. Ctrl-C stops them all.
//
// Differences from the real thing: plain http, local R2, and the verifier is
// reached directly instead of through a tunnel.
import { randomBytes } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  BIN, LIST_LOG_FILE, SIGNED_LIST_FILE, RUN_DIR, PORTS,
  startChild, waitForPort, stopAll, installSignalHandlers, requireBinaries, fixtureDirFromArgs,
} from "../../../web-prover/dev/common.mjs";
import { setup, signedArgs } from "../../../web-prover/dev/setup.mjs";
import { publish } from "./publish.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CF = path.resolve(HERE, "..");
export const LOCAL = { lists: 8790, bank: 5184, console: 5194, verifier: PORTS.verifier, prover: PORTS.prover };
const LOG_URL = `http://127.0.0.1:${LOCAL.lists}/log.jsonl`;
const LIST_URL = `http://127.0.0.1:${LOCAL.lists}/lists/current.bin`;
const TOKENS_FILE = path.join(RUN_DIR, "hosted-local-tokens.json");

/** Two secrets for this machine only, kept between runs so restarts keep working. */
function tokens(fresh) {
  if (!fresh && existsSync(TOKENS_FILE)) return JSON.parse(readFileSync(TOKENS_FILE, "utf8"));
  const t = { backend: randomBytes(32).toString("hex"), session: randomBytes(32).toString("hex"), staff: randomBytes(24).toString("hex") };
  writeFileSync(TOKENS_FILE, JSON.stringify(t) + "\n", { mode: 0o600 });
  return t;
}

export function prepare(args) {
  requireBinaries(["verifier", "publish"]);
  const out = setup({ fixtureDir: fixtureDirFromArgs(args), fresh: args.includes("--fresh"), signed: true, logUrl: LOG_URL, ...signedArgs(args) });
  publish({ log: LIST_LOG_FILE, list: SIGNED_LIST_FILE, local: true });
  const t = tokens(args.includes("--fresh"));
  // `cf dev` reads these; git ignores the file.
  writeFileSync(path.join(CF, "bank/.dev.vars"), `BACKEND_TOKEN=${t.backend}\nSESSION_SECRET=${t.session}\n`, { mode: 0o600 });
  return { ...out, tokens: t };
}

const proverCommand = (s) => `VITE_ALLOWED_PUBLISHERS=${s.chainId}:${s.publisher}=${LOG_URL} npm run dev`;

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [command, ...args] = process.argv.slice(2);
  if (command !== "prepare" && command !== "run") {
    console.error("usage: local.mjs prepare|run [--wallet <0x address>] [--chain-id <n>] [--fresh]");
    process.exit(1);
  }
  try {
    const out = prepare(args);
    const s = out.signed;
    const verifierEnv = `ZKPOF_MODEA_BACKEND_TOKEN and ZKPOF_MODEA_STAFF_TOKEN from ${TOKENS_FILE}`;
    if (command === "prepare") {
      console.log(`
Prepared (nothing is running yet).
  Publisher: ${s.publisher}   chain ${s.chainId}${s.wallet ? `   wallet on the list: ${s.wallet}` : ""}
  Log and list are in the local stand-in for R2.

Start, in this order:
  1. lists Worker    cd deploy/cloudflare/lists && npx cf dev        (port ${LOCAL.lists})
  2. verifier        ${BIN.verifier} ${out.configFile}
                     with ${verifierEnv}
  3. bank Worker     cd deploy/cloudflare/bank && npx cf dev         (port ${LOCAL.bank})
  4. prover page     cd web-prover && ${proverCommand(s)}
  5. console Worker  (optional) build web/ first, then cd deploy/cloudflare/console && npx cf dev   (port ${LOCAL.console})
`);
    } else {
      installSignalHandlers();
      const dev = (name) => startChild(name, "npx", ["cf", "dev"], { cwd: path.join(CF, name) });
      // The verifier downloads the log at startup, so the lists Worker comes first.
      const lists = dev("lists");
      await waitForPort(LOCAL.lists, "lists Worker", 60000, lists);
      const verifier = startChild("verifier", BIN.verifier, [out.configFile], {
        env: { ...process.env, ZKPOF_MODEA_BACKEND_TOKEN: out.tokens.backend, ZKPOF_MODEA_STAFF_TOKEN: out.tokens.staff },
      });
      await waitForPort(LOCAL.verifier, "verifier", 30000, verifier);
      const bank = dev("bank");
      await waitForPort(LOCAL.bank, "bank Worker", 60000, bank);
      const consoleBuilt = existsSync(path.resolve(CF, "../../web/dist/index.html"));
      if (consoleBuilt) await waitForPort(LOCAL.console, "console Worker", 60000, dev("console"));
      console.log(`
The hosted layout is up on this machine (nothing is deployed).
  Demo Bank:      http://127.0.0.1:${LOCAL.bank}/
  Lists Worker:   ${LOG_URL}   and   ${LIST_URL}
  Verifier:       http://127.0.0.1:${LOCAL.verifier}/   (customer routes need the backend token)
  Staff console:  ${consoleBuilt ? `http://127.0.0.1:${LOCAL.console}/` : "not started: web/dist is not built"}
                  Staff token: in ${TOKENS_FILE} ("staff")
  Publisher:      ${s.publisher}   chain ${s.chainId}${s.wallet ? `\n  Wallet on the list: ${s.wallet} (no balance was read)` : ""}

Start the prover page in another terminal (cd web-prover):
  ${proverCommand(s)}
Then open the Demo Bank and press "Prove you qualify".

To withdraw the list while it runs:
  ${BIN.publish} withdraw --log ${LIST_LOG_FILE} --key-file ${path.join(RUN_DIR, "publisher-key.hex")} --chain-id ${s.chainId} --policy-id ${s.policyId} --epoch ${s.epoch}
  node deploy/cloudflare/scripts/publish.mjs --log ${LIST_LOG_FILE} --list ${SIGNED_LIST_FILE} --local
Ctrl-C stops everything.`);
    }
  } catch (e) {
    console.error(String(e.message || e));
    await stopAll();
    process.exit(1);
  }
}
