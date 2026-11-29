# Hosting the signed-lists version

Four pieces on Cloudflare, and the verifier on an ordinary server (or, to
start with, on your own machine behind a Cloudflare Tunnel).

Status: **run locally, never deployed.** Everything under "Run it on this
machine" has been run, including one proof made by the built prover page. Nothing in "Deploy" has: it needs your Cloudflare
sign-in. Still a protocol simulation, and the bank here is a stand-in.

| Piece | Where | Folder |
|---|---|---|
| Signed log and list files | R2 bucket `zkpof-lists`, read through a Worker | `cloudflare/lists` |
| Prover page | Static files, no server code | `cloudflare/prover` (built from `web-prover/`) |
| Demo bank: customer page, and the only caller of the verifier's customer routes | Worker | `cloudflare/bank` |
| Bank staff console | Worker in front of the built `web/` app | `cloudflare/console` |
| Verifier | A server or your machine | `verifier/` (image), `crates/modea-verifier` |

The Workers are built with Cloudflare's `cf` command (`cloudflare.config.ts`),
not Wrangler. One install serves all four:

```bash
cd deploy/cloudflare && npm install
```

## What the verifier needs when it is not on localhost

Two things were added for this, both in its README:

- **`log_url`** in its config, instead of `log_file`: it downloads the log
  from the lists Worker. A copy is reused for `log_cache_secs` (default 2),
  which is the longest a withdrawal can go unnoticed. If the download fails,
  every request is refused; it never falls back to an older copy.
- **`ZKPOF_MODEA_BACKEND_TOKEN`**: a secret only the bank Worker knows. With
  it set, the customer routes refuse any call that does not carry it. Without
  it, anyone who can reach the verifier can act as any account. Always set it
  when the verifier is reachable from outside the machine.

The staff routes are reachable from the internet for the first time in this
layout (through the console Worker). They are protected only by the staff
token, so make it long and random.

## Run it on this machine

No Cloudflare account, nothing deployed. The Workers run in Cloudflare's local
runtime and R2 is a local stand-in.

```bash
cargo build --release -p zk-pof-modea-verifier -p zk-pof-modea-publisher
```

```bash
node deploy/cloudflare/scripts/local.mjs run --fresh
```

That makes a publisher key, signs a policy and a list, uploads both to the
local R2, and starts the lists Worker, the verifier (reading the log by URL,
with the backend token set), the bank Worker and, if `web/dist` is built, the
console Worker. It prints the command for the prover page. Add
`--wallet <0x address> --chain-id 1` to put a real wallet on the list.

`local.mjs prepare` does the setup and starts nothing.

Differences from a real deployment: plain http, local R2, and the verifier is
reached directly instead of through a tunnel. Cloudflare's own response
headers and caching are only seen once deployed.

## Deploy

Nothing here has been run. Sign in first: `cd deploy/cloudflare && npx cf auth login`.

1. **Publisher key, policy, list.** As in [docs/SIGNED_LISTS.md](../docs/SIGNED_LISTS.md).
   Note the publisher's address and the policy's fingerprint.
2. **Lists Worker.**
   ```bash
   node deploy/cloudflare/scripts/deploy.mjs lists
   ```
   It should offer to create the R2 bucket `zkpof-lists` if it does not exist
   (not yet seen: this has never been deployed) and prints the Worker's
   address. Then upload (the list first, then the log):
   ```bash
   node deploy/cloudflare/scripts/publish.mjs --log <log.jsonl> --list <list.bin>
   ```
3. **Prover page.** Built to trust that one publisher and log:
   ```bash
   node deploy/cloudflare/scripts/build-prover.mjs --chain-id 1 --publisher <0x address> --log-url https://<lists address>/log.jsonl
   ```
   ```bash
   node deploy/cloudflare/scripts/deploy.mjs prover
   ```
4. **Verifier.** Copy `verifier/verifier-config.example.json`, fill it in, and
   start the verifier with two long random values in
   `ZKPOF_MODEA_BACKEND_TOKEN` and `ZKPOF_MODEA_STAFF_TOKEN`. To give a
   verifier on your own machine a public address without renting a server:
   ```bash
   cloudflared tunnel --url http://127.0.0.1:8787
   ```
   (`cloudflared` is Cloudflare's tunnel program; it is not installed by
   anything here.) This puts a service on your machine on the internet. Only
   do it with the backend token set, and stop it when you are done. A quick
   tunnel gets a new address every time it starts, so the bank and console
   Workers have to be deployed again with the new address. The
   server image in `verifier/Dockerfile` has not been built yet.
5. **Bank Worker.** Put the same backend token, and a second random value, in
   `deploy/cloudflare/bank/bank.secrets.env` (git ignores it):
   ```
   BACKEND_TOKEN=<the verifier's ZKPOF_MODEA_BACKEND_TOKEN>
   SESSION_SECRET=<another long random value>
   ```
   ```bash
   ZKPOF_VERIFIER_URL=https://<verifier address> ZKPOF_PROVER_URL=https://<prover address>/ ZKPOF_LIST_URL=https://<lists address>/lists/current.bin node deploy/cloudflare/scripts/deploy.mjs bank
   ```
6. **Console Worker.** Build `web/` with `VITE_ENABLE_BANK_CONSOLE=1 npm run build`, then:
   ```bash
   ZKPOF_VERIFIER_URL=https://<verifier address> node deploy/cloudflare/scripts/deploy.mjs console
   ```

`deploy.mjs` refuses to deploy a Worker that would point at localhost. Add
`--dry-run` to any of these to see what would be sent, without signing in.

To publish a new list or a withdrawal later, sign it with `zkpof-publish` and
run `publish.mjs` again.

## Known gaps

- **Never deployed.** Cloudflare's real headers, caching and limits are unchecked.
  The first thing to check after deploying: that a withdrawal shows within seconds.
- **The verifier image is unbuilt**, and the tunnel command has not been run here.
- **The demo bank has no sign-in.** Each browser gets its own random account in
  a signed cookie. A real bank puts its customer sign-in there.
- **The list file has one fixed name** (`lists/current.bin`). For a moment
  during an upload the log and the list can disagree; the prover page then
  refuses ("list mismatch") until both are in place.
- **The console Worker serves the whole `web/` app.** Its other pages need a
  backend that is not part of this layout and do nothing here.
- **The publisher key on the bank's own server makes the bank its own
  publisher**, which is the arrangement where it could single out a
  customer's wallet. Say so on any demo.
- No custom domains, rate limits or access rules are set up.
