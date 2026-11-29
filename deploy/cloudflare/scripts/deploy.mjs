#!/usr/bin/env node
// Deploys one piece to your Cloudflare account, after checking it is not
// about to go out pointing at localhost.
//
//   node deploy/cloudflare/scripts/deploy.mjs lists
//   ZKPOF_VERIFIER_URL=… ZKPOF_PROVER_URL=… ZKPOF_LIST_URL=… node deploy/cloudflare/scripts/deploy.mjs bank
//   ZKPOF_VERIFIER_URL=… node deploy/cloudflare/scripts/deploy.mjs console
//   node deploy/cloudflare/scripts/deploy.mjs prover        (after build-prover.mjs)
//
// Add --dry-run to see what would be sent without sending it (needs no sign-in).
// You must be signed in first: `npx cf auth login`.
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const CF = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const NEEDS = { lists: [], bank: ["ZKPOF_VERIFIER_URL", "ZKPOF_PROVER_URL", "ZKPOF_LIST_URL"], console: ["ZKPOF_VERIFIER_URL"], prover: [] };
const [piece, ...rest] = process.argv.slice(2);
const fail = (m) => { console.error(m); process.exit(1); };
if (!(piece in NEEDS)) fail("usage: deploy.mjs lists|bank|console|prover [--dry-run]");

for (const name of NEEDS[piece]) {
  const v = process.env[name] ?? "";
  if (!/^https:\/\/[^\s]+$/.test(v) || /\/\/(localhost|127\.|\[::1\])/.test(v)) fail(`${name} must be set to a public https:// address before deploying the ${piece} Worker.`);
}
const args = ["cf", "deploy"];
if (piece === "prover") {
  const dist = path.resolve(CF, "../../web-prover/dist");
  if (!existsSync(path.join(dist, "_headers"))) fail("web-prover/dist is not built for hosting. Run scripts/build-prover.mjs first.");
  args.push(dist);
}
if (piece === "console" && !existsSync(path.resolve(CF, "../../web/dist/index.html"))) fail("web/dist is not built. In web/: VITE_ENABLE_BANK_CONSOLE=1 npm run build");
if (piece === "bank") {
  // Two secrets, uploaded with the Worker and never written into the repository.
  const secrets = path.join(CF, "bank/bank.secrets.env");
  if (!existsSync(secrets)) fail(`Put BACKEND_TOKEN and SESSION_SECRET in ${secrets} first (see README). Git ignores that file.`);
  const text = readFileSync(secrets, "utf8");
  for (const k of ["BACKEND_TOKEN", "SESSION_SECRET"]) {
    const m = new RegExp(`^${k}=(.+)$`, "m").exec(text);
    if (!m || m[1].trim().length < 32) fail(`${k} in bank.secrets.env must be a long random value (32 characters or more).`);
  }
  args.push("--secrets-file", secrets);
}
if (rest.includes("--dry-run")) args.push("--dry-run");
execFileSync("npx", args, { cwd: path.join(CF, piece), stdio: "inherit" });
