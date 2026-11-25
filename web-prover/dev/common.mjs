// Shared helpers for the development harness. Node built-ins only.
import { spawn } from "node:child_process";
import { readFileSync, existsSync } from "node:fs";
import net from "node:net";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const DEV_DIR = path.dirname(fileURLToPath(import.meta.url));
export const WEB_PROVER = path.resolve(DEV_DIR, "..");
export const REPO = path.resolve(WEB_PROVER, "..");
export const RUN_DIR = path.join(DEV_DIR, ".run");
export const DEFAULT_FIXTURE = path.join(WEB_PROVER, "public/fixtures/small");

export const PORTS = { verifier: 8787, rpc: 8546, bank: 5184, prover: 5183 };
export const RELYING_PARTY = "Demo Bank";
export const ACTION = "card-tier:gold";
export const DEMO_ACCOUNT = "demo-customer-1";
// Chosen by this harness; setup.mjs writes it into the roots file and the
// tier config, mock-rpc.mjs publishes it as the entry's policyConfigHash.
export const POLICY_CONFIG_HASH = "0x" + "5c".repeat(32);
export const HEAD_BLOCK = 1_000_000;
export const VALID_UNTIL = 1_007_200;

export const BIN = {
  verifier: path.join(REPO, "target/release/zkpof-modea-verifier"),
  prove: path.join(REPO, "target/release/zkpof-prove"),
  publish: path.join(REPO, "target/release/zkpof-publish"),
};
// Signed mode (`--signed`): no contract and no RPC. The harness makes a
// publisher key and a signed list log here; the bank serves the log.
export const PUBLISHER_KEY_FILE = path.join(RUN_DIR, "publisher-key.hex");
export const LIST_LOG_FILE = path.join(RUN_DIR, "list-log.jsonl");
export const SIGNED_LIST_FILE = path.join(RUN_DIR, "signed-list.bin");
export const SIGNED_STATE_FILE = path.join(RUN_DIR, "signed.json");

export function readFixture(dir = DEFAULT_FIXTURE) {
  const req = path.join(dir, "request.json");
  if (!existsSync(req)) {
    throw new Error(`fixture not found in ${dir}; generate with: target/release/zkpof-modea-vectors fixture --entries 300 --out-dir ${dir}`);
  }
  const request = JSON.parse(readFileSync(req, "utf8"));
  const expected = JSON.parse(readFileSync(path.join(dir, "expected.json"), "utf8"));
  return {
    dir,
    request,
    expected,
    snapshotPath: path.join(dir, "snapshot.bin"),
    devKeyPath: path.join(dir, "dev-key.hex"),
  };
}

/** Fixture dir from `--fixture <dir>` or env, else the default. */
export function fixtureDirFromArgs(args = process.argv.slice(2)) {
  const i = args.indexOf("--fixture");
  return path.resolve(i >= 0 ? args[i + 1] : process.env.HARNESS_FIXTURE || DEFAULT_FIXTURE);
}

export function portOpen(port, host = "127.0.0.1") {
  return new Promise((resolve) => {
    const s = net.connect({ port, host });
    s.once("connect", () => { s.destroy(); resolve(true); });
    s.once("error", () => resolve(false));
  });
}

export async function waitForPort(port, label, timeoutMs = 30000, child) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (child && child.exitCode !== null) throw new Error(`${label} exited early (code ${child.exitCode})`);
    if (await portOpen(port)) return;
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`${label} did not open port ${port} within ${timeoutMs} ms`);
}

const children = new Set();
export let shuttingDown = false;

/** Spawn a child whose output lines are prefixed with `[name]`. */
export function startChild(name, cmd, args, opts = {}) {
  const child = spawn(cmd, args, { cwd: REPO, stdio: ["ignore", "pipe", "pipe"], ...opts });
  children.add(child);
  const pipe = (stream, out) => {
    let buf = "";
    stream.on("data", (d) => {
      buf += d.toString();
      let i;
      while ((i = buf.indexOf("\n")) >= 0) {
        out.write(`[${name}] ${buf.slice(0, i)}\n`);
        buf = buf.slice(i + 1);
      }
    });
    stream.on("end", () => { if (buf) out.write(`[${name}] ${buf}\n`); });
  };
  pipe(child.stdout, process.stdout);
  pipe(child.stderr, process.stdout);
  child.on("exit", () => children.delete(child));
  child.on("error", (e) => console.error(`[${name}] spawn error: ${e.message}`));
  return child;
}

export async function stopAll() {
  shuttingDown = true;
  const list = [...children];
  for (const c of list) if (c.exitCode === null) c.kill("SIGTERM");
  const deadline = Date.now() + 4000;
  while (list.some((c) => c.exitCode === null && c.signalCode === null) && Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, 100));
  }
  for (const c of list) if (c.exitCode === null && c.signalCode === null) c.kill("SIGKILL");
}

export function installSignalHandlers(onStop) {
  let stopping = false;
  const h = async () => {
    if (stopping) return;
    stopping = true;
    await stopAll();
    if (onStop) onStop();
    process.exit(0);
  };
  process.on("SIGINT", h);
  process.on("SIGTERM", h);
}

export function requireBinaries(names) {
  const missing = names.filter((n) => !existsSync(BIN[n]));
  if (missing.length) {
    const hints = { verifier: "cargo build --release -p zk-pof-modea-verifier", prove: "cargo build --release -p zk-pof-modea-prover", publish: "cargo build --release -p zk-pof-modea-publisher" };
    throw new Error(`missing binaries: ${missing.map((n) => BIN[n]).join(", ")}\nbuild with: ${missing.map((n) => hints[n]).join(" && ")}`);
  }
}

export const b64url = (buf) => Buffer.from(buf).toString("base64url");
export const fromB64url = (s) => Buffer.from(s, "base64url");
export const isMain = (metaUrl) => process.argv[1] && fileURLToPath(metaUrl) === path.resolve(process.argv[1]);
