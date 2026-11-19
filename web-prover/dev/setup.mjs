#!/usr/bin/env node
// Writes dev/.run/{verifier-config.json,roots.json} consistent with a fixture.
// Usage: node web-prover/dev/setup.mjs [--fixture <dir>] [--fresh]
//   --fresh  also deletes the verifier's sqlite database (new challenges/grants).
import { mkdirSync, writeFileSync, rmSync, existsSync } from "node:fs";
import path from "node:path";
import {
  RUN_DIR, PORTS, RELYING_PARTY, ACTION, POLICY_CONFIG_HASH, HEAD_BLOCK, VALID_UNTIL,
  readFixture, fixtureDirFromArgs, isMain,
} from "./common.mjs";

export function setup({ fixtureDir, fresh = false } = {}) {
  const fx = readFixture(fixtureDir);
  const r = fx.request;
  mkdirSync(RUN_DIR, { recursive: true });
  const sqlite = path.join(RUN_DIR, "verifier.sqlite");
  if (fresh) for (const suffix of ["", "-wal", "-shm", "-journal"]) if (existsSync(sqlite + suffix)) rmSync(sqlite + suffix);

  const rootsFile = path.join(RUN_DIR, "roots.json");
  const configFile = path.join(RUN_DIR, "verifier-config.json");
  const roots = {
    head_block: HEAD_BLOCK,
    roots: [{
      root: r.solventSetRoot,
      policy_id: r.policyId,
      epoch: r.epoch,
      policy_config_hash: POLICY_CONFIG_HASH,
      provenance: "balances_proven",
      valid_until: VALID_UNTIL,
      revoked: false,
      finalized: true,
      chain_id: r.chainId,
      oracle: r.oracle,
    }],
  };
  const config = {
    relying_party: RELYING_PARTY,
    chain_id: r.chainId,
    oracle: r.oracle,
    sqlite_path: sqlite,
    bind: `127.0.0.1:${PORTS.verifier}`,
    roots_file: rootsFile,
    request_ttl_secs: 600,
    tiers: [{
      action: ACTION,
      policy_id: r.policyId,
      policy_config_hash: POLICY_CONFIG_HASH,
      min_streak: r.minStreak,
      min_provenance: "balances_proven",
      grant_ttl_secs: 2592000,
    }],
  };
  writeFileSync(rootsFile, JSON.stringify(roots, null, 2) + "\n");
  writeFileSync(configFile, JSON.stringify(config, null, 2) + "\n");
  return { configFile, rootsFile, sqlite, fixture: fx };
}

if (isMain(import.meta.url)) {
  const args = process.argv.slice(2);
  const out = setup({ fixtureDir: fixtureDirFromArgs(args), fresh: args.includes("--fresh") });
  console.log(`wrote ${out.configFile}\nwrote ${out.rootsFile}`);
}
