# web-prover

A browser prover for Mode A membership proofs: the same circuit as
[`circuits/membership`](../circuits/membership/README.md), proved in a web
page with `noir_js` and `bb.js`.

**This is a spike, not a product.** See
[docs/BROWSER_PROVER_SPIKE.md](../docs/BROWSER_PROVER_SPIKE.md) for the plan,
what was measured and what is unresolved.

**It must be served from its own origin, never the relying party's.** A page
the bank serves could read the wallet address before any proof exists.

## Layout

| Path | What |
|---|---|
| `src/core/` | Proving core, in a Web Worker: request and EIP-712 digest, list parsing and tree, signer recovery, circuit inputs, proving and self-check, reading the published root. `types.ts` is the contract with the interface |
| `src/ui/` | The flow: state machine (`flow.ts`), screens, wallet connectors, mock scenarios |
| `src/circuit/` | The compiled circuit and verification key, copied from `circuits/membership` by `npm run circuit` |
| `dev/` | Development harness: a demo bank in front of the real verifier, and a mock chain endpoint. See `dev/README.md` |
| `bench.html`, `src/bench.ts` | Timing page used for the figures in `docs/PERFORMANCE.md`. Development only |
| `bench/` | Recorded measurements |

## Configuration

Set at build time. The page fails closed without them: it will not let a
wallet connect.

| Variable | Meaning |
|---|---|
| `VITE_RPC_URL` | The endpoint used to read the published root before any wallet is connected. Must not be the relying party's |
| `VITE_ALLOWED_PUBLISHERS` | Comma-separated `<chainId>:<publisher address>=<log URL>`. Trusts lists signed by that key into the log at that URL, with no contract and no RPC endpoint. A signed list is the publisher's word. See [docs/SIGNED_LISTS.md](../docs/SIGNED_LISTS.md) |
| `VITE_ALLOWED_ORACLES` | Comma-separated `<chainId>:<oracle address>` pairs this prover trusts. A request naming any other source is refused. Without this, a relying party could publish its own list on its own contract |

The request link never supplies either.

## Running it

```bash
npm install
npm run fixtures
```

In one terminal, the demo bank, the real verifier and a mock chain endpoint:

```bash
node dev/run.mjs
```

In another, the prover page (the oracle value is the one in
`public/fixtures/small/request.json`):

```bash
VITE_RPC_URL=http://127.0.0.1:8546 VITE_ALLOWED_ORACLES=31337:0x7da6710443958c24a32c9716c5258ea84f9c9349 npm run dev
```

Then open `http://127.0.0.1:5184/?dev=1`. The `?dev=1` adds a development-key
wallet option, which exists only in development builds.

## Wallets

The connect screen lists every wallet extension in the browser by name
(EIP-6963: MetaMask, Rabby and others announce themselves), and falls back to
the browser's default wallet when none does. No wallet is asked for anything
until the customer picks it, and nothing about the choice is stored.

- If the wallet refuses to sign because it is set to another network, the page
  asks it to switch and tries once more. It never adds a network.
- Only ordinary key-based accounts work. A smart-contract wallet (Safe, a smart
  account) cannot sign with its own key; the page says so and sends nothing.
- No real wallet has been tried yet: tests and one browser run used stand-ins.
- Not built: WalletConnect, phone wallets, direct hardware-wallet support.

Screens without any backend: `http://localhost:5183/?mock=ok`, and
`not-eligible`, `small-group`, `root-mismatch`, `expired`, `slow`.

## Tests

```bash
npm test
```

The end-to-end test generates a real proof and checks it with the native
Barretenberg at `~/.bb/bb`, so it needs that installed. It keeps its own
copy of the reference string in a temporary directory and does not touch
`~/.bb-crs`.

```bash
node dev/roundtrip.mjs
```

checks the bank, verifier and return format without a browser.

## Threads

Proving uses every core only when the page is cross-origin isolated, which
needs two response headers (`vite.config.ts` sets them). Without them it
runs on one thread, about five times slower. To serve without the headers:

```bash
ZKPOF_NO_ISOLATION=1 npm run dev
```

## Third parties the page contacts

- **Google Fonts**, for two typefaces. Learns that someone opened the page.
- **`crs.aztec.network`**, from inside `bb.js`, for a 16 MB reference string
  on first use. The request is the same for everyone.

Neither receives anything about the customer's wallet. Both should be
self-hosted before this is more than a prototype.
