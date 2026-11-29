#!/usr/bin/env node
// Builds the prover page for hosting: bakes in the one publisher it trusts
// and adds the response headers file.
//
//   node deploy/cloudflare/scripts/build-prover.mjs --chain-id <n> --publisher <0x address> --log-url <https://…/log.jsonl>
//
// The publisher's address and log address are fixed at build time on purpose:
// a link can never tell the page whom to trust.
import { execFileSync } from "node:child_process";
import { copyFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const WEB_PROVER = path.resolve(HERE, "../../../web-prover");
const args = process.argv.slice(2);
const val = (n) => { const i = args.indexOf(n); return i >= 0 ? args[i + 1] : undefined; };
const chainId = val("--chain-id"), publisher = val("--publisher"), logUrl = val("--log-url");

const local = /^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?\//.test(logUrl ?? "");
if (!/^[1-9]\d*$/.test(chainId ?? "") || !/^0x[0-9a-fA-F]{40}$/.test(publisher ?? "") || !(local || /^https:\/\/[^\s=,]+$/.test(logUrl ?? ""))) {
  console.error("usage: build-prover.mjs --chain-id <n> --publisher <0x address> --log-url <https://…/log.jsonl>");
  process.exit(1);
}
execFileSync("npx", ["vite", "build"], {
  cwd: WEB_PROVER,
  stdio: "inherit",
  env: { ...process.env, VITE_ALLOWED_PUBLISHERS: `${chainId}:${publisher.toLowerCase()}=${logUrl}`, VITE_ALLOWED_ORACLES: "", VITE_RPC_URL: "", VITE_ENABLE_MOCK: "" },
});
copyFileSync(path.resolve(HERE, "../prover/_headers"), path.join(WEB_PROVER, "dist/_headers"));
console.log(`\nBuilt web-prover/dist, trusting publisher ${publisher.toLowerCase()} on chain ${chainId} with the log at ${logUrl}.`);
console.log("Deploy it with: node deploy/cloudflare/scripts/deploy.mjs prover");
