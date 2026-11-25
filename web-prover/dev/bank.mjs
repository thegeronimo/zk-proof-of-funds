#!/usr/bin/env node
// "Demo Bank" web server (the relying party's own frontend/backend).
//  - serves dev/bank/ (the demo page)
//  - proxies /v1/* to the verifier, adding x-account-id from a session cookie THIS server sets
//    (the browser never chooses the account header; any x-account-id it sends is dropped)
//  - serves the fixture snapshot at /snapshot.bin with CORS + CORP for the isolated prover page
//  - serves the publisher's signed list log at /log.jsonl when the harness made one (--signed)
//  - DEVELOPMENT ONLY: /dev/dev-key returns the fixture's development key (disable with --no-dev-key)
// Usage: node web-prover/dev/bank.mjs [--fixture <dir>] [--list <list file>] [--port 5184] [--verifier-port 8787]
//        [--prover-url http://localhost:5183/] [--no-dev-key]
import http from "node:http";
import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { readFileSync, existsSync, statSync, createReadStream } from "node:fs";
import path from "node:path";
import { DEV_DIR, PORTS, DEMO_ACCOUNT, RELYING_PARTY, ACTION, LIST_LOG_FILE, readFixture, fixtureDirFromArgs, isMain } from "./common.mjs";

const MIME = { ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".json": "application/json" };
const flag = (args, name, dflt) => { const i = args.indexOf(name); return i >= 0 ? args[i + 1] : dflt; };

export function startBank({ fixtureDir, listFile = null, port = PORTS.bank, verifierPort = PORTS.verifier, proverUrl = `http://localhost:${PORTS.prover}/`, devKey = true, log = console.log } = {}) {
  const fx = readFixture(fixtureDir);
  const secret = randomBytes(32); // per-process: sessions do not survive a restart (the page just gets a new one)
  const sign = (v) => createHmac("sha256", secret).update(v).digest("base64url");
  const sessionCookie = () => `bank_session=${DEMO_ACCOUNT}.${sign(DEMO_ACCOUNT)}`;
  const sessionValid = (cookieHeader = "") => {
    const m = /(?:^|;\s*)bank_session=([^;]+)/.exec(cookieHeader);
    if (!m) return false;
    const [acct, mac] = m[1].split(".");
    if (acct !== DEMO_ACCOUNT || !mac) return false;
    const a = Buffer.from(mac), b = Buffer.from(sign(acct));
    return a.length === b.length && timingSafeEqual(a, b);
  };

  const server = http.createServer((req, res) => {
    const url = new URL(req.url, "http://x");
    log(`${req.method} ${url.pathname}${url.search ? " (query omitted)" : ""} from ${req.socket.remoteAddress}`);
    const headers = {};
    if (!sessionValid(req.headers.cookie)) headers["set-cookie"] = `${sessionCookie()}; Path=/; HttpOnly; SameSite=Lax`;

    if (url.pathname === "/snapshot.bin") {
      // `--list`: the list the harness signed, when it is not the fixture's (it may hold one extra wallet).
      const listPath = listFile ?? fx.snapshotPath;
      const h = { "access-control-allow-origin": "*", "cross-origin-resource-policy": "cross-origin", "content-type": "application/octet-stream", "content-length": statSync(listPath).size, "cache-control": "no-store" };
      if (req.method === "OPTIONS") return void res.writeHead(204, { ...h, "access-control-allow-methods": "GET, OPTIONS", "content-length": 0 }).end();
      res.writeHead(200, h);
      return void (req.method === "HEAD" ? res.end() : createReadStream(listPath).pipe(res));
    }

    // The publisher's signed log. In this demo the bank's server hosts it; anyone could,
    // since every entry is signed. Read fresh each time so a withdrawal shows at once.
    if (url.pathname === "/log.jsonl") {
      const h = { "access-control-allow-origin": "*", "cross-origin-resource-policy": "cross-origin", "content-type": "application/x-ndjson", "cache-control": "no-store" };
      if (req.method === "OPTIONS") return void res.writeHead(204, { ...h, "access-control-allow-methods": "GET, OPTIONS" }).end();
      if (!existsSync(LIST_LOG_FILE)) return void res.writeHead(404, h).end();
      return void res.writeHead(200, h).end(readFileSync(LIST_LOG_FILE));
    }

    if (url.pathname.startsWith("/v1/")) {
      const chunks = [];
      let size = 0;
      req.on("data", (d) => { size += d.length; if (size <= 1 << 20) chunks.push(d); });
      req.on("end", () => {
        if (size > 1 << 20) return void res.writeHead(413).end();
        const fwd = { "x-account-id": DEMO_ACCOUNT, "content-type": req.headers["content-type"] || "application/json", "content-length": Buffer.concat(chunks).length };
        const up = http.request({ host: "127.0.0.1", port: verifierPort, path: url.pathname, method: req.method, headers: fwd }, (ur) => {
          res.writeHead(ur.statusCode, { ...headers, "content-type": ur.headers["content-type"] || "application/json", "cache-control": "no-store" });
          ur.pipe(res);
        });
        up.on("error", (e) => res.writeHead(502, { "content-type": "application/json" }).end(JSON.stringify({ error: { code: "verifier_unreachable", message: e.message } })));
        up.end(Buffer.concat(chunks));
      });
      return;
    }

    if (url.pathname === "/dev/config") {
      return void res.writeHead(200, { ...headers, "content-type": "application/json" }).end(JSON.stringify({ proverUrl, relyingParty: RELYING_PARTY, action: ACTION, account: DEMO_ACCOUNT, devKeyAvailable: devKey }));
    }
    if (url.pathname === "/dev/dev-key") {
      if (!devKey) return void res.writeHead(404).end();
      return void res.writeHead(200, { ...headers, "content-type": "text/plain", "cache-control": "no-store" }).end(readFileSync(fx.devKeyPath, "utf8").trim());
    }

    // Static demo page.
    const rel = url.pathname === "/" ? "index.html" : url.pathname.slice(1);
    const file = path.join(DEV_DIR, "bank", rel);
    if (!file.startsWith(path.join(DEV_DIR, "bank") + path.sep) || !existsSync(file) || !statSync(file).isFile()) return void res.writeHead(404, headers).end("not found");
    res.writeHead(200, { ...headers, "content-type": MIME[path.extname(file)] || "application/octet-stream", "cache-control": "no-store" });
    createReadStream(file).pipe(res);
  });
  return new Promise((resolve) => server.listen(port, "127.0.0.1", () => resolve(server)));
}

if (isMain(import.meta.url)) {
  const args = process.argv.slice(2);
  const port = Number(flag(args, "--port", PORTS.bank));
  await startBank({
    fixtureDir: fixtureDirFromArgs(args),
    listFile: flag(args, "--list", null),
    port,
    verifierPort: Number(flag(args, "--verifier-port", PORTS.verifier)),
    proverUrl: flag(args, "--prover-url", process.env.PROVER_URL || `http://localhost:${PORTS.prover}/`),
    devKey: !args.includes("--no-dev-key"),
  });
  console.log(`Demo Bank listening on http://127.0.0.1:${port}/`);
}
