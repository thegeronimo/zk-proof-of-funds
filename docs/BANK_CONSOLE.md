# Bank console

The screens a relying party's staff use: what customers are asked to prove,
and what came of each proof. Built from the "Bank proof-of-funds interface"
design. Code is in `web/src/bank/`.

It talks only to the bank's own verifier service
([`crates/modea-verifier`](../crates/modea-verifier/README.md)), through
staff routes added to that service for it. It uses no wallet and reads no
chain: the verifier is what decides, so the console shows what the verifier
sees.

Status: protocol simulation, like the rest of the project. Tried by hand in
one browser against the local harness in `web-prover/dev/`. The verifier
checks real proofs, but reads published lists from a file, and both its
customer sign-in and its staff sign-in are stand-ins.

## Screens

| Route | What it does |
|---|---|
| `/console/bank` | Requirements: each one's policy, whether it can be used right now, and how many customers were asked, confirmed and refused |
| `/console/bank/new` | Set up a requirement: name, code, policy, evidence accepted, checks in a row, how long a confirmation lasts |
| `/console/bank/checks` | Every request issued, newest first, with its result. Refreshes itself |
| `/console/bank/checks/<request>` | One check: which stage of verification passed or failed, the record, each proof sent in, and what a confirmation does not tell the bank |
| `/console/bank/integrate` | How a bank's site uses the verifier, and what is missing |

The customer's side is the demo bank page in `web-prover/dev/bank/`, restyled
to the design's three phone screens: asked to prove, confirmed, not
confirmed. The proof itself is made on the prover page (`web-prover/`), which
stays on its own origin.

## Turning it on

Not in the main navigation, and absent unless the build sets
`VITE_ENABLE_BANK_CONSOLE=1`: the same treatment as the operator and policy
consoles.

| Variable | Where | Meaning |
|---|---|---|
| `VITE_ENABLE_BANK_CONSOLE=1` | web build | Expose the routes above |
| `VITE_BANK_VERIFIER_URL` | web build | Where the verifier is. Defaults to `/bank-api`, which the Vite dev server forwards |
| `BANK_VERIFIER_URL` | Vite dev server | Where `/bank-api/staff` is forwarded. Defaults to `http://127.0.0.1:8787` |
| `ZKPOF_MODEA_STAFF_TOKEN` | verifier | The staff token. Unset: the verifier has no staff routes at all |

The token is typed into the console's sign-in screen and kept for the browser
tab. It is never a `VITE_` variable, which would put it in the bundle. The dev
proxy forwards only `/staff/`: the customer routes trust a header naming the
account and must not be reachable from a browser.

## Trying it locally

Needs the pinned `nargo` and Barretenberg, as the harness does.

```bash
cargo build --release -p zk-pof-modea-verifier
```

```bash
node web-prover/dev/run.mjs --fresh
```

That prints a staff token for the run. In a second terminal, the prover page
(the command is printed too), and in a third:

```bash
cd web && VITE_ENABLE_BANK_CONSOLE=1 npm run dev
```

Open `/console/bank` and sign in with the token. Open
`http://127.0.0.1:5184/?dev=1` as the customer and press "Prove you qualify";
the check appears in the console as waiting, then confirmed.

## What was added to the verifier

In `crates/modea-verifier` (details in its README):

- **Staff routes under `/staff/v1/`**, behind a bearer token, mounted only when
  the token is set. Kept off `/v1/` because a bank's frontend proxies that
  prefix from the customer's browser.
- **A log of submissions.** Each proof that reaches verification is recorded
  as challenge, account reference, outcome code and time. No proof bytes and
  no public inputs are stored; a test reads the database file to check.
  Three refusals happen earlier and leave no row: a body that cannot be read
  (`bad_request`), a wrong statement version, and a return link the bank's
  page cannot decode, which is never posted. A cut-short return link is the
  likeliest of these, and staff see that customer as waiting, then as never
  completed, not as refused.
- **A log of customers turned away.** When the service refuses to issue a
  request (the list was withdrawn or has expired, for example) there is no
  check to show, so the Checks page lists these apart: account reference,
  requirement, reason and time. Each requirement's card counts them. A
  request for a code that is not a requirement is not recorded.
- **Requirements staff can add and remove**, stored in the database beside
  the ones in the configuration file. The two verification call sites look a
  requirement up in both places; the order of checks is unchanged.
- **`RootSource::policies()`**, so the console can offer the policies the
  verifier can see a list for.

## Where the screens differ from the design, and why

The design was drawn before the verifier was read closely. The screens follow
the verifier.

- **No "oldest list accepted" setting.** The verifier has no such rule and a
  list record carries no publication time. It always uses the latest list and
  refuses an expired one. Adding the rule would be a change to verification,
  not to a screen.
- **The policy picker lists what the verifier can see**, not the registry. A
  policy with no list the verifier can read cannot be used, so it is not
  offered. What a policy means (asset, amount) is shown when
  `config/policies.json` describes it, or when the list source states the
  policy itself (a publisher-signed log does, see
  [SIGNED_LISTS.md](SIGNED_LISTS.md)); otherwise the screen says to ask
  whoever publishes the policy.
- **"What was checked" lists the verifier's own six stages**, in the order it
  runs them, from its README. A refusal is placed at the stage its code
  belongs to. Stages after a failure show as not reached, because the
  verifier stops at the first failure.
- **A requirement cannot be edited**, only removed. Its code is in the request
  the customer signs.
- **Requirements from the configuration file are read-only here.**
- **The account column is a reference, not a name.** The verifier stores
  SHA-256 of the bank's account ID.
- **"Add it to your site" shows the real three routes, link and return
  format.** The design's button snippet, API keys, allowed sites and test
  mode do not exist, and the page lists them as missing.
- **No "send a statement instead" on the customer screens.** Nothing would
  receive it.
- **Counts cover the most recent 5,000 requests.**

## Not done

- No automated test of the screens. The staff routes are covered by
  `cargo test --release -p zk-pof-modea-verifier`.
- Not tried in a production build, behind a real reverse proxy, or in any
  browser but the one used.
- Copy buttons were not exercised.
- Staff sign-in is one shared token: no accounts, no roles, no record of who
  changed a requirement.
- The limits of Mode A apply and are stated on the screens: no uniqueness
  (one wallet can confirm several accounts), and a request can be relayed to
  someone else to complete. See [STATUS.md](../STATUS.md).
