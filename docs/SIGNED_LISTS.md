# Signed lists: Mode A without a contract

The smallest version of the bank flow that still works. No contract, no
transaction, no registry owner. A publisher signs each policy and each list
into a log; the bank's verifier and the customer's prover page check that
log instead of reading `PolicyRegistry` and `SolventSetOracle`.

Status: protocol simulation, like the rest of the project. Run end to end by
hand, once, in one browser, on the local harness.

## Who is involved

| Party | What it does |
|---|---|
| Publisher | Holds one key. Signs policies and lists into a log with `zkpof-publish`, and puts the log and each list file somewhere public |
| Bank | Runs the verifier (`crates/modea-verifier`), set to trust that publisher's key |
| Customer | Signs the bank's request in their wallet; the prover page (`web-prover/`) makes the proof |

## What is the same as the contract version

- The circuit and its proof. Not one line changed.
- The proof request. Still schema version 1, same fields, same wallet prompt.
- The list file (`ZKPOFSS2`).
- The verifier's checks, in the same order, and its staff routes.
- The bank console and the customer screens.

The source of a list is named by a chain id and a 20-byte address in both
versions. With a contract that address is the oracle's; here it is the
address of the publisher's key. Which of the two an address is comes from
configuration (the verifier's config file, the prover page's build), never
from the request or the link.

One consequence: the wallet's signing prompt labels the publisher's address
`verifyingContract`, because that is the EIP-712 domain field it travels in.
It is not a contract.

## What you give up

- **Proven balances.** A signed list is the publisher's word. The verifier
  reports every signed list as `operator_asserted`, so a requirement that
  asks for `balances_proven` cannot be met by one.
- **Proof that everyone sees the same log.** A publisher can sign two
  histories and show one to each reader. Nothing here catches that. The
  customer's prover page checks the publisher's signature, not that the bank
  was shown the same log.
- **So, the customer's privacy against a publisher working with the bank.**
  A publisher who cooperates with the bank, or a bank that is its own
  publisher, can sign a list with one wallet on it and serve it to one
  customer. The proof then names that wallet, and nobody else can see it
  happened. With a contract the list is public and the same for everyone;
  here that protection rests on trusting the publisher.
- **Completeness.** Nobody can tell who was left off a list. (True of the
  contract version too, below `range_scan_proven`.)

What is kept without a chain: a policy is defined once and cannot be
redefined, each list carries its policy's fingerprint, history cannot be
edited without breaking every later entry, and a withdrawal is seen on the
next proof.

## The log

One JSON object per line. Defined in
[`crates/modea-core/src/signed_log.rs`](../crates/modea-core/src/signed_log.rs);
the browser mirror is `web-prover/src/core/signedlog.ts`. The two are tested
against one committed vector (`crates/modea-core/testdata/`).

Every entry has `seq`, `prev` (the digest of the entry before), `signedAt`,
`policyId` and a 65-byte `signature` over the entry's EIP-712 digest. The
domain is `{ name: "ZK Proof of Funds List Log", version: "1", chainId }`: a
different name from the proof request's, so a log signature cannot pass as a
request signature.

| `kind` | Extra fields | Stands in for |
|---|---|---|
| `policy` | `policy`: the fields of `PolicyRegistry.Policy`, minus `operator` and `active` | `createPolicy`, plus the freeze |
| `list` | `epoch`, `root`, `policyConfigHash`, `memberCount`, `blockNumber`, `validUntil` | `publishRoot` |
| `withdraw` | `epoch`, `root` | `revokeRoot` |

Rules, each an error for the whole log:

1. `seq` counts from 0 with no gaps, `prev` links, `signedAt` never goes back.
2. Every entry is signed by the one publisher key.
3. A policy is defined once, for the log's chain.
4. A list names a defined policy and that policy's fingerprint, has a
   non-zero root, and a higher `epoch` than the policy's last list.
5. A withdrawal names a published list by policy, epoch and root, once.

Two differences from the contract's records:

- **`validUntil` is unix seconds**, not a block number. There is no chain
  head to compare with. The staff API reports `listClock: "unix"` and the
  bank console shows time.
- **The fingerprint is `PolicyRegistry.configHashOf`** over the policy
  fields. It is not the value an on-chain list entry carries, which also
  covers oracle-side settings. A requirement pinned for one version does not
  carry over to the other.

## The interface left open

`ListLog` in `signed_log.rs` is where a real log service goes:

```rust
pub trait ListLog: Send + Sync {
    fn read(&self) -> Result<Vec<Entry>>;
}
```

The only implementation is `FileListLog`, a file. A transparency log with
signed checkpoints would implement the same trait; the rules above and
everything built on them only need the entries in order. Putting the bank's
checkpoint into the request, so the customer's page checks the same view,
would be a change to the request format and is not built.

## Publisher tool

```bash
cargo build --release -p zk-pof-modea-publisher
```

`target/release/zkpof-publish` with no arguments prints the commands:

| Command | What it does |
|---|---|
| `keygen` | Makes the publisher key; prints its address. Refuses to overwrite |
| `policy` | Signs a policy (a JSON file) into the log; prints its fingerprint |
| `build-list` | Reads each candidate's balance over JSON-RPC at a block, keeps those at or above the minimum, works out streaks from the previous list, writes a list file. Signs nothing |
| `list` | Signs a list file's root into the log, valid for a number of seconds |
| `withdraw` | Signs a withdrawal |
| `show` | Checks a log and prints what it says |
| `demo-list` | Demonstrations only. Copies a list and adds one wallet to it without reading any balance, so a real wallet can be tried on a local setup |

`build-list` only looks at the candidates it is given, and trusts the RPC
endpoint for the balances. It prints what it read for each candidate. It has
been run against Ethereum mainnet through a public node, for the native coin
and for one ERC-20 token, with a handful of well-known addresses; it makes
one request per candidate, so a long candidates file needs a node that allows
that.

## Bank: pointing the verifier at a log

In the verifier's config file:

```json
{
  "chain_id": 1,
  "oracle": "0x<publisher address>",
  "list_source": "signed_log",
  "log_file": "/path/to/list-log.jsonl"
}
```

The log can also be read from a web address: set `log_url` instead of
`log_file` (see [deploy/README.md](../deploy/README.md)). A download is reused
for `log_cache_secs` (default 2), and a failed download refuses everything
rather than falling back to an older copy.

The verifier re-reads and re-checks the whole log on every request and every
proof, and refuses to start on a log that does not verify. If a later reading
no longer contains what it read before, it refuses everything (`internal`)
for as long as that stays true. That memory is not kept across a restart: a
log cut short while the verifier is down is accepted when it comes back.

## Prover page

```bash
VITE_ALLOWED_PUBLISHERS=<chainId>:<0x publisher address>=<log URL> npm run dev
```

The page fetches the log from that URL, checks every entry against that
address, and only then compares the list. An address listed as both a
contract (`VITE_ALLOWED_ORACLES`) and a publisher is trusted as neither. No
RPC endpoint is needed for a signed source.

## Trying it locally

Needs the pinned `nargo` and Barretenberg.

```bash
cargo build --release -p zk-pof-modea-verifier -p zk-pof-modea-publisher
```

```bash
node web-prover/dev/run.mjs --signed --fresh
```

That makes a publisher key, signs a policy and the fixture's list, starts the
verifier and the demo bank, and prints the command for the prover page and
one to withdraw the list while it runs.

To try a real browser wallet (MetaMask, Rabby), put its address on the list
and use a chain id the wallet already knows:

```bash
node web-prover/dev/run.mjs --signed --fresh --wallet <0x your address> --chain-id 1
```

Then open the bank page without `?dev=1`. `--wallet` takes an address, never a
key. No balance is read: the address is simply added (`zkpof-publish
demo-list`), so this shows the wallet flow and nothing about funds. This has
not yet been done with a real wallet.

## Guided walkthrough: every role, real balances

```bash
node web-prover/dev/walkthrough.mjs --wallet <0x your address>
```

One person plays the publisher, the bank's staff and the customer in turn.
The script stops at each change of role and says what to do and what to look
for:

1. Publisher: make a key, sign the rule, look up balances, sign the list.
2. Bank staff: set the requirement in the console.
3. Customer: sign in a browser wallet and make the proof.
4. Bank staff: read the check, and see what the bank did not learn.
5. Publisher: withdraw the list.
6. Customer: get refused.

Here the list is built from real balances. `build-list` reads your wallet and
the addresses in `web-prover/dev/walkthrough-candidates.txt` from a chain
node, and only those at or above the minimum go on the list. A wallet that
holds too little is told so, and the walkthrough stops: it could not make a
proof.

| Flag | Default |
|---|---|
| `--rpc-url` | A public Ethereum node. It sees every address looked up, yours included |
| `--chain-id` | 1 |
| `--token` | None: the chain's own coin |
| `--threshold` | 1000000000000000 smallest units (0.001 ETH) |
| `--candidates` | `web-prover/dev/walkthrough-candidates.txt` |

It needs `npm install` done in `web-prover/` and `web/`, and ports 8787,
5184, 5183 and 5194 free. It starts the verifier with no requirements, the
demo bank, the prover page and the staff console, and stops them at the end.

The default candidates are a few well-known public addresses, so the list is
short and the prover page warns that privacy is weaker than usual. A real
publisher would use a holder export here; that is not built.

Tested against a local chain (`anvil --chain-id 1`) with funded test
addresses and the fixture's development key (`--dev-key`), in a browser: the
requirement added in the console, the proof made in the browser against the
three-wallet list and confirmed, the check read in the console, the list
withdrawn, and the next request refused. The wallet-below-the-minimum stop
was tried against Ethereum mainnet with a public address. Not yet done with a
real wallet holding a real balance.

## Not done

- **No real log service.** A file, or a file behind a web address. Split
  views are not detected.
- **Hosting is run locally only.** The Cloudflare layout in `deploy/` has
  never been deployed.
- **The verifier's memory of the log is per process.**
- **The whole log is re-checked on every read**, several times per request.
  Fine for a short log; a long one needs a cache.
- **No screen for the publisher.** Policies are signed with the command-line
  tool; the policy console still writes to the registry contract only.
- **The desktop prover (`zkpof-prove`) cannot check a signed log.** Only the
  browser prover can.
- **No holder export.** `build-list` checks the candidates it is given;
  finding every holder of an asset needs an indexer.
- **No automated browser test** of the signed flow.
- **The publisher key is a plain file.** No hardware key, no rotation. A new
  key is a new source address, so every bank and prover build must be
  reconfigured.
- Mode A's own limits are unchanged: no uniqueness, and a request can be
  relayed. See [STATUS.md](../STATUS.md).
