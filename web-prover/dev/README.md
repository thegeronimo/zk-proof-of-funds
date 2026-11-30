# Development harness: a "bank" around the browser prover

Plays the relying party so the whole loop can be exercised locally:
bank issues a request -> customer is sent to the prover page -> prover returns a proof -> bank verifies it and grants a tier.
Node built-ins only; no install step. Run everything from the repo root.

## Prerequisites

```
cargo build --release -p zk-pof-modea-verifier -p zk-pof-modea-prover
target/release/zkpof-modea-vectors fixture --entries 300 --out-dir web-prover/public/fixtures/small   # if missing
```
`nargo` (~/.nargo/bin) and Barretenberg (~/.bb/bb) must be installed (the verifier shells out to `bb`).

## Run

```
node web-prover/dev/run.mjs                 # setup + verifier + mock RPC + bank; Ctrl-C stops all
cd web-prover && VITE_RPC_URL=http://127.0.0.1:8546 VITE_ALLOWED_ORACLES=31337:0x7da6710443958c24a32c9716c5258ea84f9c9349 npm run dev     # prover page (vite is pinned to 5183)
```
Open http://127.0.0.1:5184/?dev=1 and press "Prove you qualify". `?dev=1` makes the bank pass the
fixture's development key to the prover (`?devkey=`): development only. Flags for `run.mjs`: `--fresh` (new database),
`--wrong-root`, `--revoked`, `--wrong-chain` (mock RPC misbehaves), `--fixture <dir>`.

`run.mjs` also gives the verifier a staff token (a fresh one per run unless `ZKPOF_MODEA_STAFF_TOKEN` is set) and prints it:
the bank staff console in `web/` signs in with it (see `docs/BANK_CONSOLE.md`). The bank server proxies only `/v1/*`, so the
staff routes are not reachable through port 5184.

Signed lists with a real browser wallet: `node web-prover/dev/run.mjs --signed --fresh --wallet <0x address> --chain-id 1`
puts that address on the list (no balance is read) and makes requests for a chain the wallet knows. Open the bank page
without `?dev=1`. See `docs/SIGNED_LISTS.md`.

Headless check, no browser: `node web-prover/dev/roundtrip.mjs` (add `--wrong-root` to check the native prover refuses).
Setup alone: `node web-prover/dev/setup.mjs [--fresh]` (writes `dev/.run/`, which is gitignored).

## Signed lists (no contract)

```bash
node web-prover/dev/run.mjs --signed --fresh
```

Needs `cargo build --release -p zk-pof-modea-publisher` as well. No mock RPC
is started. The harness makes a publisher key and a signed log in
`dev/.run/`, the bank serves the log at `/log.jsonl`, and the printed prover
command uses `VITE_ALLOWED_PUBLISHERS` instead of the RPC variables. It also
prints a command that withdraws the list while everything is running. See
[docs/SIGNED_LISTS.md](../../docs/SIGNED_LISTS.md).

## Guided walkthrough (every role, real balances)

```bash
node web-prover/dev/walkthrough.mjs --wallet <0x your address>
```

Plays the publisher, the bank's staff and the customer in turn, stopping at
each change of role. The list is built from balances read from a chain node
(`--rpc-url`, default a public Ethereum node), so a wallet below the minimum
is left off. Also starts the prover page and the staff console (port 5194);
needs `npm install` in `web-prover/` and `web/`. Flags and what has been
tested: [docs/SIGNED_LISTS.md](../../docs/SIGNED_LISTS.md).

## Ports and what each piece stands in for

| Port | Piece | Production equivalent |
|---|---|---|
| 5184 | `bank.mjs`: bank page, `/v1/*` proxy, `/snapshot.bin` | the bank's web app and backend; the snapshot is served by the operator/CDN |
| 8787 | Rust `zkpof-modea-verifier` (via the proxy only) | the bank's verifier service |
| 8546 | `mock-rpc.mjs`: `eth_chainId`, `eth_call` for `latestSetIndex` / `getSetEntry` | the customer's own Ethereum RPC reading `SolventSetOracle` |
| 5183 | prover page (vite, owned elsewhere) | the hosted browser prover |

- The bank sets a signed session cookie and adds `x-account-id` itself; an `x-account-id` from the browser is dropped. In
  production this is the bank's real login. The verifier's `DemoHeaderAuthenticator` is a stand-in.
- Roots come from a static file in the verifier (`.run/roots.json`), not from chain. The mock RPC separately publishes the
  same root for the prover's on-chain check. `--wrong-root` makes them disagree: the prover refuses.
- The mock RPC logs every method and `eth_call` data. The data contains only a selector, the policy id and a set index.
  No address appears.
- `/snapshot.bin` carries `Access-Control-Allow-Origin: *` and `Cross-Origin-Resource-Policy: cross-origin` because the prover
  page is cross-origin isolated. The mock RPC allows CORS for the same reason.
- Fixture mapping: the bank's relying party is "Demo Bank", tier `card-tier:gold`, min streak and policy/epoch/root/oracle/chain
  come from the fixture; the policy config hash (`0x5c..5c`) and provenance (`balances_proven`) are chosen by `setup.mjs`.

## What this harness shows about the return path

- The proof comes back in the URL fragment: `<return>#proof=<base64url(JSON bundle)>`. Browsers do not send fragments to
  servers, so the bank's server never sees it in a request line; the bank page's own script reads it, clears it with
  `history.replaceState`, and POSTs it to `/v1/proofs`. (The page's script, and anything else running in that page, can
  read it; so can browser extensions.)
- Size, measured by `roundtrip.mjs` on a real bundle: the proof is 16256 bytes; the bundle JSON 32968 bytes; the fragment
  is **43965 characters**. That worked as a fragment in the cases we know about but is large for a URL: some
  chat apps, in-app browsers or intermediaries may truncate or refuse it, and it is not exercised in a real browser here.
- The return URL is not part of the signed request. The `ProofRequest` the customer signs (and the public inputs the
  proof is bound to) contains the relying party, account, action, policy, epoch, root, min streak, challenge and expiry, but
  no return URL. So whoever can alter the prover link can send the proof somewhere else. A *stolen* proof is of limited use,
  per `crates/modea-verifier/src/service.rs`: it is bound to the request's challenge and account hash, and `submit_inner`
  rejects it unless the challenge was issued to the authenticated account submitting it (`challenge_wrong_account`), is unused
  (`challenge_used`) and unexpired. It reveals nothing about the wallet (the proof is zero-knowledge). What a link-altering
  attacker can do is deny the customer the grant (the challenge expires unused after 600 s) or, if they hold the session,
  redeem it themselves.
- **The relay case is not covered by those checks.** An attacker who is a genuine customer of the bank obtains a request for
  THEIR OWN account and gets a victim to prove it (by sending the victim the link, with or without altering `return`). Every
  on-page check passes: the request is genuine, the oracle and root match, the list is the published one, and the victim's
  wallet is on it. The proof comes back bound to the attacker's account and challenge, and the victim's proof unlocks the
  attacker's account. **Mode A cannot prevent this by cryptography:** the account is an opaque 32-byte value the wallet
  cannot interpret, and there is no uniqueness (nothing stops one wallet proving for many accounts, or many accounts using
  one wallet). The mitigations are outside the proof: (1) show the customer who is asking and for what (the page shows the
  relying party, the action and the destination host before anything is sent), (2) the bank binds each request to a live,
  logged-in session so a link cannot be forwarded to someone else, and (3) the bank signs the return origin into the request
  (or otherwise fixes it server-side), so `return` cannot be altered. The prover page also cannot tell whether the host in
  `return` is the bank's, which is why the Send button names the destination host and says only that the relying party asked
  for it.
  It does not stop a link that points at a different relying party's request either; the customer must check the name shown.
- The prover page only trusts the on-chain root check for an oracle it was built to trust: set
  `VITE_ALLOWED_ORACLES=<chainId>:<0x oracle>[,...]` when running or building it (for this fixture,
  `VITE_ALLOWED_ORACLES=31337:0x7da6710443958c24a32c9716c5258ea84f9c9349`). Unset or empty, the page refuses to connect a wallet.
- Download-and-upload remains the fallback: the native `zkpof-prove --out bundle.json` (and presumably the page's own
  download) produces the same bundle, which the customer uploads to the bank. That avoids the URL-size and redirect issues.

## Not covered

The in-browser half (prover page reading the link, signing, navigating back with `#proof=`) was not exercised when this
harness was written; `roundtrip.mjs` substitutes the native prover for it using the same request and bundle format.
