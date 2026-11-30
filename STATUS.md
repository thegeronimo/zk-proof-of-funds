# Project status

Short, honest answer to "what works, what doesn't, what's next". Detail lives
in [EXECUTION_PLAN.md](EXECUTION_PLAN.md); this page exists so nobody has to
read 1,500 lines to find out whether something is safe to rely on.

**Last updated**: 2026-11-22 (signed lists added; bank console added 2026-11-20; Mode A desktop flow added 2026-11-19; everything else as of 2026-07-27, end of Phase 16).

---

## The one-line version

> The protocol is implemented and its soundness bugs are fixed, but **no proof
> has ever been verified by a Solidity contract**. Until that happens, every
> user-facing surface says "protocol simulation", and that wording is correct.

---

## What this system actually proves

Precision matters here, because the marketing-shaped version of this sentence
is false:

> The prover controls the signing key of an **externally-owned account** whose
> address was in a committed set of addresses classified as meeting a balance
> threshold at one or more **historical sampled blocks**.

It does **not** establish beneficial ownership, exclusive key control, absence
of liabilities or encumbrances, that the funds were not borrowed, that the
balance still exists now, or anything about smart-contract accounts (Safe,
ERC-4337, passkeys — all unsupported).

"Solvency" would be the wrong word: solvency is assets minus liabilities, and
this measures a historical on-chain asset predicate. Interfaces say
"threshold-balance attestation".

A **streak of N** means the threshold was met at N *sampled observations*, one
per epoch — not held continuously. Funds can leave and return between samples.
Because the sample points are drawn from entropy nobody can predict while the
window is open, evading them means holding the balance most of the time — that
is an economic deterrent, not a proof.

---

## Verified vs. not

| Claim | Status | How it is established |
|---|---|---|
| Contract logic binds every public value | ✅ Verified | `contracts/test/E2EMutation.t.sol` — one-field-at-a-time mutation matrix, validated with negative controls |
| MPT verifier agrees with a production client | ✅ Verified | `crates/common/tests/mpt_differential.rs` — differential fuzz vs `alloy-trie` (reth's implementation) |
| Guest circuits match their host mirrors | ✅ Verified | `cargo test --test privacy_v2_integration -- --ignored` — real ELFs in the SP1 emulator |
| A real proof exists and verifies | ✅ Verified | `zkpof-e2e derivation-compressed` — real recursive STARK, checked by SP1's verifier |
| **A proof verifies on-chain (EVM)** | ❌ **NOT verified** | Needs the Groth16 wrap; see below |
| MPT verifier reviewed by a cryptographer | ❌ **NOT done** | Third-party task |

### Mode A desktop flow (Noir circuit, off-chain verification)

Added 2026-11-19 from the dedicated-membership-circuit spec. Separate from
the SP1 path above. `crates/common` and the guest programs are untouched in
the source tree (the Mode A code lives in `crates/modea-*`); the guests were
not rebuilt and their verification keys were not re-derived in this pass.

| Claim | Status | How it is established |
|---|---|---|
| Circuit matches the Rust reference | ✅ Verified | 330 stored vectors plus a 10,000-witness differential fuzz (seed 1): no disagreement. `zkpof-modea-vectors run` / `fuzz` |
| Each constraint is load-bearing | ✅ Verified | `circuits/membership/scripts/negative_controls.py`: 11 weakened circuits, all caught |
| Barretenberg itself rejects bad signatures and keys | ✅ Verified | `scripts/bb_tamper.py`: 15 tampered witnesses, none yields a valid proof |
| Tampered public inputs fail verification; ZK is on | ✅ Verified | `cargo test -p zk-pof-modea-toolchain` |
| Desktop targets (G1 of that spec) | ✅ Met on one machine | Apple M2 Max: ~2 s proof, ~0.6 GB, 16 KB proof, 35 ms verify. [docs/PERFORMANCE.md](docs/PERFORMANCE.md) |
| Prover output and network traffic carry nothing private | ✅ Verified | `cargo test -p zk-pof-modea-prover` inspects the bundle, the log and every request sent |
| Verifier enforces every server check, replay and concurrency | ✅ Verified | `cargo test -p zk-pof-modea-verifier`, with negative controls on replay, concurrency, wrong account, expiry |
| Poseidon2 tree comparison (spec M3) | ⚠️ Gate count only | Same circuit with a Poseidon2 tree: 61,586 gates vs 253,859. Proving time not measured (no reference tree to build a witness from); operator-side cost of binding a second root not estimated; no decision made |
| SP1 control arm (accelerated crypto + Groth16 wrap) | ❌ **NOT measured** | The wrap runs only on amd64 |
| Measured on x86 Linux | ❌ **NOT done** | Needs a second machine |
| CI workflow `modea-circuit.yml` | ❌ **Never executed** | Written; unproven until a runner runs it |
| Verifier reads roots from the chain | ❌ **NOT done** | `RootSource` has only a static-file implementation |
| Prover's on-chain root check against a live deployment | ❌ **NOT tested** | Decoder and flow tested against a mock RPC only |
| Backend `/snapshot.bin` endpoint | ⚠️ Compiles, not exercised over HTTP | Encoding is tested in `zk-pof-modea-core` |
| Prover is a self-contained binary | ❌ **NOT done** | Shells out to installed `nargo` and `bb` |
| Circuit reviewed by someone who did not write it | ❌ **NOT done** | An AI sub-agent read found no break; that is not an independent human review |
| Product contract (uniqueness, wallets, publisher, tier expiry) | ❌ **Open** | Built on the assumption that Mode A without uniqueness is the product |

Mode A has **no uniqueness**: one wallet can qualify several accounts.

### Browser prover spike (`web-prover/`)

Added 2026-11-19. A prototype, not a product. Plan and findings:
[docs/BROWSER_PROVER_SPIKE.md](docs/BROWSER_PROVER_SPIKE.md).

| Claim | Status | How it is established |
|---|---|---|
| A proof made by the browser libraries is accepted by native Barretenberg | ✅ Verified | `web-prover/src/core/e2e.test.ts` runs `bb verify` on it |
| Browser code matches the Rust reference (digest, public inputs, list root and path) | ✅ Verified | Tests against values the Rust reference writes into each fixture |
| Full round trip in a browser: bank → prover page → proof → bank grants | ✅ Done once, by hand | Chromium, development key as the wallet, demo bank in `web-prover/dev/` in front of the real verifier |
| Desktop browser speed | ✅ Measured in one browser | About 3.5 s to prove with threads, 17 s without. [docs/PERFORMANCE.md](docs/PERFORMANCE.md) |
| Wallet picker: lists each installed extension (EIP-6963), asks the wallet to change network when it must, refuses a wallet that cannot sign with its own key | ✅ Tested with stand-ins | `web-prover/src/ui/wallet.test.ts`; once by hand in Chromium with two stand-in wallets announced from the page console, through to "Confirmed" |
| A real wallet extension (MetaMask, Rabby), hardware wallets | ❌ **NOT tested** | No real wallet has signed. To try one with a real balance check: `node web-prover/dev/walkthrough.mjs --wallet <address>` |
| WalletConnect and phone wallets | ❌ Not built | |
| Hosted layout (Cloudflare Workers for the log, lists, prover page, demo bank and console; verifier reading the log by URL and requiring a backend token) | ✅ Run locally, by hand, once | `deploy/README.md`. Worker tests in `deploy/cloudflare/*/test`, verifier tests in `crates/modea-verifier/tests/hosted.rs`; one browser run through local Workers to "Confirmed", then a withdrawal refused |
| The same, deployed to Cloudflare; the verifier server image; a tunnel to the verifier | ❌ **NOT done** | Needs a Cloudflare sign-in. The image has never been built |
| Safari, Firefox, any phone, any in-app browser | ❌ **NOT tested** | |
| Peak memory in the browser | ❌ **NOT measured** | |
| The 44,000-character return link in browsers other than Chromium | ❌ **NOT tested** | |
| Automated in-browser test of the flow | ❌ **None** | The flow is covered by state-machine unit tests and one manual run |
| Protection against a relayed request | ❌ **Not possible in Mode A** | A genuine customer can get someone else to prove a request for the first customer's account. See the spike document |
| Who hosts the page, whose RPC endpoint, which oracles are trusted | ❌ **Open** | The page fails closed without a configured RPC endpoint and oracle allowlist |

### Bank console (`web/src/bank/`)

Added 2026-11-20. Staff screens for a relying party, on staff routes added to
the Mode A verifier. Details: [docs/BANK_CONSOLE.md](docs/BANK_CONSOLE.md).

| Claim | Status | How it is established |
|---|---|---|
| Staff routes refuse without the token and are absent from the customer router | ✅ Verified | `cargo test --release -p zk-pof-modea-verifier` |
| Refusals and grants are logged with no proof material | ✅ Verified | Same suite; the test searches the database file for proof bytes |
| A requirement added by staff issues and grants like a configured one | ✅ Verified | Same suite, with a real proof |
| Full loop with the screens: customer asked → waiting → proof → confirmed, and a refused proof | ✅ Done once, by hand | Chromium, local harness, development key as the wallet |
| Automated test of the screens | ❌ **None** | |
| Staff sign-in | ❌ **Stand-in** | One shared token |
| Verifier reads lists from the chain | ❌ **NOT done** | Still the static file; the console shows what the file says |

### Signed lists (Mode A with no contract)

A publisher signs policies and lists into a log; the verifier and the browser
prover check the log instead of the contracts. Details and limits:
[docs/SIGNED_LISTS.md](docs/SIGNED_LISTS.md).

| Piece | State |
|---|---|
| Log format and rules (`crates/modea-core/src/signed_log.rs`) | Unit-tested; Rust and TypeScript agree on a committed vector |
| Verifier reading a signed log | Tested with one real proof, plus expiry, withdrawal, a shortened log and an edited log |
| Publisher tool (`zkpof-publish`) | Automated tests use a stand-in balance server. `build-list` also run by hand against Ethereum mainnet (native coin and one token, eight well-known addresses) |
| Guided walkthrough (`web-prover/dev/walkthrough.mjs`) | Every role on one machine, list built from balances read from a chain node. Run in a browser against a local chain with the development key: requirement added, proof made and confirmed, list withdrawn, next request refused. Not with a real wallet holding a real balance |
| Browser prover | Tried by hand once on the local harness: proof made, sent, confirmed; then list withdrawn and the next request refused |
| Bank console | Shows time-based expiry and the policy's meaning from the log. Two pages looked at by hand (requirements, new requirement); check detail and integrate not opened in this mode |

Not done: a real log service (the `ListLog` interface has only a file behind
it, so two readers being shown different logs is not detected), a publisher
screen, signed-log support in the desktop prover. A signed list is the
publisher's word: it never counts as proven balances.

### Why the EVM leg is outstanding

SP1 wraps proofs to Groth16 by shelling out to Succinct's `sp1-gnark` Docker
image, which is published for **amd64 only**. On Apple Silicon it cannot run
at all — with or without Docker, at any amount of RAM.

The fix is not local: `.github/workflows/real-proof-e2e.yml` runs it on
GitHub's amd64 runners. That workflow is **written but has never executed**
(no remote is configured). So the EVM claim is *plumbed*, not *demonstrated*.

**Do not remove the "protocol simulation" labelling until that workflow is
green on a commit.**

---

## Phase status

| Phase | What | Status |
|---|---|---|
| 0–14 | Foundation → Privacy V2 → front-end parity | ✅ Complete |
| 15 | Protocol soundness (external-review blockers) | ✅ Complete except external `mpt.rs` review |
| 16 | Ops hardening + honest presentation | ✅ Complete |
| 17 | Mode A/B split, browser prover (**gate G1**) | 🟡 Next |
| 18 | Direct EIP-1186 state proof (**gate G2**), deferred capabilities | 🟢 After 17 |

Phases 17 and 18 are **decision-gated spikes**, not more remediation. The
external review's own framing was that measurements — not architectural
preference — should choose the default proving mode. G1 asks whether a
Noir/Barretenberg circuit can prove membership fast enough on a phone; G2 asks
whether proving one EIP-1186 path directly beats maintaining a global solvent
set. Build and benchmark before committing to either.

---

## What the 2026-07 external review changed

An external protocol review found six critical/high issues. All were verified
against the code before any work started, and all were confirmed. Full
assessment table in [EXECUTION_PLAN.md](EXECUTION_PLAN.md#external-review-2026-07--findings-assessment).
The headline fixes:

- **MPT** — the verifier accepted an empty proof as proof-of-absence against
  *any* root, which let an operator censor qualifying accounts from a root
  advertised as complete. Now absence must be proven.
- **Streaks** — one funded snapshot could be replayed into an arbitrarily long
  streak. Epochs must now be sequential with strictly advancing reference
  blocks, and the reference block is *sampled* from post-window entropy rather
  than chosen by the publisher.
- **Scan ranges** — `numBlocks` was decoded and discarded. The range is now
  proven from block headers and stored on-chain, and `proven: bool` became a
  three-valued `Provenance` enum, because "balances proven" and "list complete"
  are different claims.
- **Policy mutability** — a published root's meaning could be rewritten under
  it. Roots now pin their own config hash, vkeys, and expiry; policies freeze
  on first publication.
- **Proof binding** — membership proofs were bearer tokens, replayable at any
  verifier and front-runnable out of the mempool. They now carry a presentation
  context (verifier, action, beneficiary, nonce, deadline).

### Breaking changes

Nothing was ever deployed, so there is no migration path and none is needed:

| Blob | Before | After |
|---|---|---|
| Membership public values | 224 B | **448 B** |
| Derivation public values | 416 B | **448 B** |
| Scan public values | 160 B | **224 B** |

`SetEntry.proven: bool` → `Provenance` enum; `Policy` gains `startBlock` and
`version`.

---

## Conventions that are easy to get wrong

- **Empty set vs. no set.** An empty solvent set hashes to
  `SHA256("zkpof-empty-solvent-set-v1")`, so "nobody qualified this epoch" is
  publishable. `bytes32(0)` still means "no root at all". The discriminator for
  the first epoch is `prevBlockNumber == 0`, *not* an empty previous entry list.
- **`maxBlockAge` changed meaning.** It now bounds how long *after the epoch
  window closes* a publication may land — not the age of the reference block,
  which the publisher no longer chooses.
- **A wrong ERC-20 balance slot is a liveness failure, not a safety one.** With
  correct non-inclusion handling, a proof against the wrong slot proves the slot
  absent, so the balance reads zero and the candidate is excluded. It can never
  credit a balance, and `balanceSlot` is committed publicly so the
  misconfiguration is visible.
- **Test discipline: use negative controls.** Every safety test added in Phase
  15/16 was validated by reintroducing the bug and confirming the test fails.
  A passing test that *cannot* fail is worthless, and this codebase has already
  shipped one (the original MPT fixtures reproduced the very bug they should
  have caught).

---

## Running things

```bash
cargo test --workspace                 # Rust: common, agent, differential fuzz
cd contracts && forge test             # Solidity: 195 tests incl. mutation matrix
cd sdk && npx vitest run               # SDK, incl. cross-language vectors
cd web && npx tsc --noEmit && npm run build

bash scripts/real-proof-e2e.sh         # full proof pipeline (see below)
```

`real-proof-e2e.sh` degrades by platform: it always runs the compressed-proof
tier, the mutation matrix, and an anvil deployment, and skips the Groth16 legs
with an explicit message on arm64. `SKIP_VKEYS=1` skips SP1 setup (minutes per
program); `--skip-build` reuses already-built guest ELFs.

### Environment notes

- Git worktrees do **not** inherit `contracts/lib` (Foundry submodules),
  `node_modules`, or `target/` — install or copy them.
- The Groth16 circuit artifact is ~8 GB and caches at `~/.sp1/circuits`. It is
  useless on arm64; delete it if you are not on x86_64.
