#!/usr/bin/env node
// Writes dev/.run/{verifier-config.json,roots.json} consistent with a fixture.
// Usage: node web-prover/dev/setup.mjs [--fixture <dir>] [--fresh] [--signed [--wallet <0x address>] [--chain-id <n>]]
//   --fresh   also deletes the verifier's sqlite database (new challenges/grants).
//   --signed  no contract: makes a publisher key, signs a policy and the fixture's
//             list into a log with zkpof-publish, and points the verifier at the log.
//   --wallet    (signed only) also puts this address on the list, so a real browser
//               wallet can be tried. An address, never a key. No balance is read.
//   --chain-id  (signed only) the chain the request names. A real wallet may refuse
//               to sign for a network it does not know; 1 is known to every wallet.
import { mkdirSync, writeFileSync, rmSync, existsSync, copyFileSync } from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import {
  RUN_DIR, PORTS, RELYING_PARTY, ACTION, POLICY_CONFIG_HASH, HEAD_BLOCK, VALID_UNTIL,
  BIN, PUBLISHER_KEY_FILE, LIST_LOG_FILE, SIGNED_LIST_FILE, SIGNED_STATE_FILE,
  readFixture, fixtureDirFromArgs, isMain,
} from "./common.mjs";

/** A fresh publisher key and a log holding one policy and the fixture's list. */
function publishSigned(fx, { wallet = null, chainId = null } = {}) {
  const r = { ...fx.request, chainId: chainId ?? fx.request.chainId };
  const pub = (...args) => execFileSync(BIN.publish, args, { encoding: "utf8" });
  for (const f of [PUBLISHER_KEY_FILE, LIST_LOG_FILE, SIGNED_STATE_FILE]) if (existsSync(f)) rmSync(f);
  // The list the bank serves: the fixture's, or a copy with the given wallet added.
  if (wallet) pub("demo-list", "--base", fx.snapshotPath, "--add", wallet, "--streak", String(Math.max(1, r.minStreak)), "--out", SIGNED_LIST_FILE);
  else copyFileSync(fx.snapshotPath, SIGNED_LIST_FILE);
  const publisher = /0x[0-9a-f]{40}/.exec(pub("keygen", "--key-file", PUBLISHER_KEY_FILE))[0];
  const policyFile = path.join(RUN_DIR, "policy.json");
  // What the demo policy says. The fixture's list is synthetic, so these
  // numbers describe nothing real; they exist to be signed and fingerprinted.
  writeFileSync(policyFile, JSON.stringify({
    policyId: r.policyId,
    thresholdWei: "10000000000000000000",
    tokenAddress: "0x" + "00".repeat(20),
    chainId: r.chainId,
    epochLengthBlocks: 7200,
    maxBlockAge: 256,
    rootTTLBlocks: 50400,
    scope: "demo-signed",
    trustedMode: true,
    startBlock: 0,
    version: 1,
  }, null, 2) + "\n");
  const signer = ["--log", LIST_LOG_FILE, "--key-file", PUBLISHER_KEY_FILE, "--chain-id", String(r.chainId)];
  const fingerprint = /fingerprint (0x[0-9a-f]{64})/.exec(pub("policy", ...signer, "--policy-file", policyFile))[1];
  pub("list", ...signer, "--list-file", SIGNED_LIST_FILE, "--valid-for-secs", "86400");
  const state = { publisher, fingerprint, chainId: r.chainId, policyId: r.policyId, epoch: r.epoch, wallet };
  writeFileSync(SIGNED_STATE_FILE, JSON.stringify(state, null, 2) + "\n");
  return state;
}

/** `--wallet <0x address>` and `--chain-id <n>` from the command line. */
export function signedArgs(args) {
  const val = (name) => { const i = args.indexOf(name); return i >= 0 ? args[i + 1] : null; };
  const chain = val("--chain-id");
  return { wallet: val("--wallet"), chainId: chain === null ? null : Number(chain) };
}

export function setup({ fixtureDir, fresh = false, signed = false, wallet = null, chainId = null, logUrl = null } = {}) {
  if (!signed && (wallet || chainId)) throw new Error("--wallet and --chain-id need --signed");
  if (wallet && !/^0x[0-9a-fA-F]{40}$/.test(wallet)) throw new Error("--wallet must be a 0x address (20 bytes). Never pass a key.");
  if (chainId !== null && !(Number.isSafeInteger(chainId) && chainId > 0)) throw new Error("--chain-id must be a positive number");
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
  let signedState = null;
  if (signed) {
    signedState = publishSigned(fx, { wallet, chainId });
    config.chain_id = signedState.chainId;
    // The source address is the publisher key's; lists are the publisher's word.
    config.oracle = signedState.publisher;
    config.list_source = "signed_log";
    // `logUrl`: the verifier downloads the log from a web address, as a hosted one does.
    if (logUrl) config.log_url = logUrl;
    else config.log_file = LIST_LOG_FILE;
    delete config.roots_file;
    config.tiers[0].policy_config_hash = signedState.fingerprint;
    config.tiers[0].min_provenance = "operator_asserted";
  } else {
    writeFileSync(rootsFile, JSON.stringify(roots, null, 2) + "\n");
  }
  writeFileSync(configFile, JSON.stringify(config, null, 2) + "\n");
  return { configFile, rootsFile, sqlite, fixture: fx, signed: signedState };
}

if (isMain(import.meta.url)) {
  const args = process.argv.slice(2);
  const out = setup({ fixtureDir: fixtureDirFromArgs(args), fresh: args.includes("--fresh"), signed: args.includes("--signed"), ...signedArgs(args) });
  console.log(`wrote ${out.configFile}\nwrote ${out.signed ? LIST_LOG_FILE : out.rootsFile}`);
}
