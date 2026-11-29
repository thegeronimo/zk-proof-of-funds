#!/usr/bin/env node
// Puts a list file and the signed log into the R2 bucket the lists Worker reads.
//
//   node deploy/cloudflare/scripts/publish.mjs --log <log.jsonl> --list <list.bin> [--name current] [--local]
//
// The list goes up first, then the log, so nobody is pointed by the log at a
// list that is not there yet. `--local` writes to the local stand-in for R2
// that `cf dev` reads; without it, to the real bucket in your Cloudflare account.
import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const BUCKET = "zkpof-lists";
const LISTS_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../lists");

export function publish({ log, list, name = "current", local = false }) {
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/.test(name)) throw new Error("--name may hold letters, digits, dot, dash and underscore");
  for (const f of [log, list]) if (!existsSync(f)) throw new Error(`no file at ${f}`);
  const put = (key, file, type) =>
    execFileSync("npx", ["cf", "r2", "objects", "put", key, "--bucket-name", BUCKET, "--file", path.resolve(file), "--content-type", type, ...(local ? ["--local"] : [])], {
      cwd: LISTS_DIR,
      stdio: ["ignore", "ignore", "inherit"],
    });
  put(`lists/${name}.bin`, list, "application/octet-stream");
  put("log.jsonl", log, "application/x-ndjson");
  return { listKey: `lists/${name}.bin`, logKey: "log.jsonl" };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  const val = (n, d) => { const i = args.indexOf(n); return i >= 0 ? args[i + 1] : d; };
  try {
    const out = publish({ log: val("--log"), list: val("--list"), name: val("--name", "current"), local: args.includes("--local") });
    console.log(`uploaded ${out.listKey} then ${out.logKey} to ${args.includes("--local") ? "the local stand-in for R2" : `R2 bucket ${BUCKET}`}`);
  } catch (e) {
    console.error(String(e.message || e));
    process.exit(1);
  }
}
