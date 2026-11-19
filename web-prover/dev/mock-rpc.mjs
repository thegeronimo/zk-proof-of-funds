#!/usr/bin/env node
// Mock JSON-RPC endpoint standing in for the user's own Ethereum RPC.
// Answers eth_chainId, and eth_call to latestSetIndex(bytes32) / getSetEntry(bytes32,uint256)
// for the fixture's single published set. Logs method + eth_call data of every request,
// so you can see that nothing about the customer's address is ever sent.
//
// Usage: node web-prover/dev/mock-rpc.mjs [--fixture <dir>] [--port 8546]
//          [--wrong-root] [--revoked] [--wrong-chain]
// (or env MOCK_RPC_MODE=wrong-root|revoked|wrong-chain)
import http from "node:http";
import { readFixture, fixtureDirFromArgs, PORTS, POLICY_CONFIG_HASH, VALID_UNTIL, HEAD_BLOCK, isMain } from "./common.mjs";

const hex = (n) => BigInt(n).toString(16).padStart(64, "0");
const strip = (h) => h.replace(/^0x/, "").toLowerCase();

export function startMockRpc({ fixtureDir, port = PORTS.rpc, modes = new Set(), log = console.log } = {}) {
  const fx = readFixture(fixtureDir);
  const r = fx.request;
  const chainId = BigInt(r.chainId) + (modes.has("wrong-chain") ? 1n : 0n);
  const root = modes.has("wrong-root") ? "ee".repeat(32) : strip(r.solventSetRoot);
  const entry = () =>
    "0x" + [
      root,
      strip(POLICY_CONFIG_HASH),
      "aa".repeat(32), // membershipVKey (unused by the prover)
      "bb".repeat(32), // derivationVKey
      hex(r.epoch),
      hex(HEAD_BLOCK), // blockNumber
      hex(1_700_000_000), // publishedAt
      hex(VALID_UNTIL),
      hex(fx.expected.entries), // memberCount
      hex(1), // provenance: balances proven
      hex(0), hex(0),
      hex(modes.has("revoked") ? 1 : 0),
    ].join("");

  const cors = {
    "access-control-allow-origin": "*",
    "access-control-allow-methods": "POST, OPTIONS",
    "access-control-allow-headers": "content-type",
    "access-control-max-age": "600",
  };
  const policy = strip(r.policyId);

  function answer(req) {
    if (req.method === "eth_chainId") return { result: "0x" + chainId.toString(16) };
    if (req.method === "eth_call") {
      const call = req.params?.[0] ?? {};
      const data = strip(call.data ?? "");
      if (call.to && strip(call.to) !== strip(r.oracle)) return { error: { code: -32000, message: "no contract at that address" } };
      // keccak256 is not in node:crypto, so calls are told apart by length, as in the
      // prover's own test mock: 4-byte selector + policyId = latestSetIndex(bytes32);
      // selector + policyId + index = getSetEntry(bytes32,uint256).
      const args = data.slice(8);
      if (args.slice(0, 64) !== policy) return { error: { code: -32000, message: "execution reverted: unknown policy" } };
      if (data.length === 8 + 64) return { result: "0x" + hex(0) };
      if (data.length === 8 + 128) {
        return BigInt("0x" + args.slice(64, 128)) === 0n ? { result: entry() } : { error: { code: -32000, message: "execution reverted: no such set" } };
      }
      return { error: { code: -32000, message: "execution reverted: unexpected calldata" } };
    }
    return { error: { code: -32601, message: `method ${req.method} not supported by the mock` } };
  }

  const server = http.createServer((req, res) => {
    if (req.method === "OPTIONS") {
      log(`OPTIONS ${req.url} (CORS preflight)`);
      res.writeHead(204, cors).end();
      return;
    }
    let body = "";
    req.on("data", (d) => (body += d));
    req.on("end", () => {
      let out;
      try {
        const j = JSON.parse(body);
        const a = answer(j);
        const data = j.method === "eth_call" ? ` data=${j.params?.[0]?.data} to=${j.params?.[0]?.to}` : "";
        log(`${j.method}${data}${a.error ? ` -> error: ${a.error.message}` : ""}`);
        out = { jsonrpc: "2.0", id: j.id ?? null, ...a };
      } catch {
        log(`unparseable request body (${body.length} bytes)`);
        out = { jsonrpc: "2.0", id: null, error: { code: -32700, message: "parse error" } };
      }
      res.writeHead(200, { "content-type": "application/json", ...cors }).end(JSON.stringify(out));
    });
  });
  return new Promise((resolve) => server.listen(port, "127.0.0.1", () => resolve(server)));
}

if (isMain(import.meta.url)) {
  const args = process.argv.slice(2);
  const modes = new Set(args.filter((a) => a.startsWith("--") && ["--wrong-root", "--revoked", "--wrong-chain"].includes(a)).map((a) => a.slice(2)));
  if (process.env.MOCK_RPC_MODE) modes.add(process.env.MOCK_RPC_MODE);
  const pi = args.indexOf("--port");
  const port = pi >= 0 ? Number(args[pi + 1]) : PORTS.rpc;
  await startMockRpc({ fixtureDir: fixtureDirFromArgs(args), port, modes });
  console.log(`mock RPC listening on http://127.0.0.1:${port} modes=[${[...modes].join(",") || "honest"}]`);
}
