# Performance: sizes, proving cost, and scaling

What each step of the Privacy V2 flow costs, and how it grows.

> **These timings are estimates, not measurements.** Sizes below are exact:
> they follow from the data formats. Cycle counts and times are
> back-of-envelope figures and have not been benchmarked. Replace them with
> measured values (see [How to measure](#how-to-measure)) before quoting them
> anywhere.

Two facts shape every number here:

- The SP1 guest programs do not use SP1's accelerated (patched) crypto crates,
  so secp256k1, SHA-256 and Keccak run as plain RISC-V instructions.
- Every proof that reaches the chain is Groth16-wrapped. The wrapped proof is
  about 260 bytes and costs about 270k gas to verify however much work it
  covers, so cost differences are all in *generation*.

## Summary

| # | Step | Who | Input | Work done | Output size | Rough time or cost |
|---|---|---|---|---|---|---|
| 1 | Fetch balances | Operator | One `eth_getProof` call per candidate | Plain RPC, no proving | ~2 KB per candidate measured (ERC-20); ~0.6 GB at 300k | 350 proofs in one request took 1.3 s; RPC-bound at scale |
| 2 | Derivation proof | Operator | Every candidate's state proof, plus the whole previous set | ~5 trie nodes hashed per candidate (measured, ERC-20), then the set tree rebuilt | ~260 B proof + 448 B public values | Measured on a laptop: 7 min at 61 candidates, 32 min at 350, before the wrap; not feasible on a laptop at 300k |
| 3 | Scan proof (optional) | Operator | Every receipt of every block in the range | Rebuilds each block's receipts trie | ~260 B proof + 224 B public values | Heaviest step; grows with block count |
| 4 | Publish root | Operator, or anyone holding a valid proof | Proof, public values, ~600 B block header | One Groth16 check on-chain | One root per epoch | ~270k gas plus storage |
| 5 | Download set | User | Paged API, at most 10,000 entries per request | None | 24 B per address | Seconds |
| 6 | Build witness | User | The full set | About 2 hashes per address, outside the proof | ~19 to 21 sibling hashes, ~0.7 KB | About a second |
| 7 | Membership proof | User | Secret key, streak, Merkle path | 2 curve multiplications, 1 hash-to-curve, 1 Keccak, ~21 SHA-256 | ~260 B proof + 448 B public values | Minutes on a desktop CPU; not feasible on a phone today |
| 8 | Verify and consume | Relying protocol | ~0.7 KB of calldata | One Groth16 check on-chain, nullifier lookup | One nullifier marked used | ~270k gas plus storage |

## Candidates versus the solvent set

Derivation cost scales with the number of **candidates** (addresses checked),
not with the size of the **solvent set** (addresses that qualified), and not
with the number of users. A candidate that fails the threshold still costs a
full state-proof verification inside the proof. See
[PRIVACY_V2.md §4.4](../PRIVACY_V2.md) for the worked example.

## The set download (steps 5 and 6)

Each entry is a 20-byte address plus a 4-byte streak:

```
entry size = 20 B + 4 B = 24 B
raw size   = entries x 24 B
```

| Policy | Approximate entries | Raw size | API requests (10,000 per page) |
|---|---|---|---|
| At least 10 ETH | ~300,000 (rough; no current figure found) | 300,000 x 24 B = 7.2 MB | 30 |
| At least 1 ETH | ~1,300,000 (Etherscan, early 2025, via Cointelegraph) | 1,300,000 x 24 B = 31.2 MB | 130 |

The API returns JSON, so the bytes on the wire are several times the raw size.

To build the Merkle path the client hashes the whole set once: one hash per
leaf plus one per internal node, about `2 x entries` SHA-256 calls. That is
around a second even at 1.3 million entries.

## The membership proof (step 7)

### Why it takes minutes

The statement is small. The time comes from the proving pipeline:

1. **Curve arithmetic as CPU instructions.** Deriving the public key and the
   nullifier each need a secp256k1 scalar multiplication. Unaccelerated, each
   is millions of RISC-V instructions. Estimated total for the program: on the
   order of 10 million cycles.
2. **Three proving stages.** A STARK proof of the execution, a recursive
   compression to constant size, then a wrap to Groth16. The last two cost
   roughly the same however small the program is. One
   [independent benchmark](https://nomos-tech.notion.site/Preliminary-Research-ZKVM-s-for-CL-Design-1fd261aa09df819d9fdad4662e481c67)
   measured the wrap alone at about 94 seconds on CPU.
3. **CPU-only client.** `membership_prover.rs` builds the prover with the CPU
   backend.

### Why not on a phone

- The Groth16 wrap needs about 16 GB of RAM and an ~8 GB circuit artifact.
- The wrap runs through Succinct's `sp1-gnark` Docker image. Earlier notes
  here and in `scripts/real-proof-e2e.sh` say it is published for amd64
  only. That was true of the v6.0.0 image; the v6.1.0 image that SP1 6.10
  pulls is published for arm64 as well (registry manifest checked
  2026-11-19). The wrap has still not been run on Apple Silicon, and the
  script still skips it there.
- The proof needs the raw secret key, which browser and mobile wallets do not
  expose. `zkpof-client` is the only supported path today.

### How it scales with the set size

Inside the proof, only the Merkle path depends on the set: one SHA-256 per
tree level, and

```
levels = ceil(log2(entries))
```

| Entries | Levels = hashes in the proof |
|---|---|
| 1,000 | 10 |
| 300,000 | 19 |
| 1,300,000 | 21 |
| 100,000,000 | 27 |

Growing the set from 300,000 to 100 million adds 8 hashes. At an estimated
15,000 cycles per unaccelerated SHA-256, the whole 21-level path is

```
21 x 15,000 = 315,000 cycles, about 3% of ~10,000,000
```

and it adds nothing to the two fixed stages. Proving time is effectively flat
in the set size. A bigger set buys a bigger anonymity set at almost no proving
cost; the price is bandwidth (step 5).

## The Mode A membership proof (measured)

Unlike the rest of this page, **this section is measured**. It covers the
dedicated Noir circuit in [`circuits/membership`](../circuits/membership/README.md),
which replaces step 7 for the off-chain (relying-party server) case. It
proves a wallet signature, the address and the SHA-256 Merkle path; it has no
nullifier.

Machine: Apple M2 Max, 12 cores, macOS. nargo 1.0.0-beta.15, Barretenberg
3.0.0-nightly.20251104, UltraHonk with zero-knowledge on. 10 runs per figure,
median / 90th percentile. Raw data: `circuits/membership/bench/`.

| Stage | 300,000 entries | 1,300,000 entries |
|---|---|---|
| Snapshot (compact binary, 84 B + 24 B per entry) | 7.2 MB | 31.2 MB |
| Snapshot available, cold (localhost download) | 4 / 4 ms | 13 / 14 ms |
| Root recomputed and path built, one pass | 155 / 156 ms | 698 / 703 ms |
| Witness generated | 102 / 103 ms | 106 / 108 ms |
| Proof generated | 1,668 / 1,689 ms | 1,832 / 1,864 ms |
| Whole flow, cold | 2.01 / 2.03 s | 2.74 / 2.78 s |
| Whole flow, warm (snapshot cached) | 1.99 / 2.02 s | 2.53 / 2.56 s |
| Peak memory, largest process | 577 / 579 MB | 581 / 589 MB |
| Verification by the relying party | 35 / 39 ms | 35 / 37 ms |

| Fixed quantity | Value |
|---|---|
| Gates | 253,859 |
| Proof | 16,256 bytes |
| Public inputs | 160 bytes |

Against the spec's desktop targets (proof within 10 s, flow within 15 s warm,
under 2 GB, proof under 20 KB, verification under 100 ms): all met on this
machine.

What these figures do not cover:

- **Real network time.** The cold download is from localhost.
- **Wallet signing.** A human step; the benchmark signs with a development key.
- **An x86 Linux machine.** Not measured. The spec asks for one.
- **Phones.** Out of scope for this pass.
- **The SP1 control arm** (accelerated crypto plus the Groth16 wrap). Not
  measured. See the note on the `sp1-gnark` image under "Why not on a phone".

Reproduce with:

```bash
cargo build --release -p zk-pof-modea-prover -p zk-pof-modea-toolchain
python3 circuits/membership/scripts/bench_flow.py --entries 1300000
```

## The Mode A proof in a browser (measured, one browser)

The same circuit, proved in a web page by [`web-prover`](../web-prover/README.md)
with `noir_js` and `bb.js` (WebAssembly). Also measured, with narrower
coverage than the native figures above.

Machine: Apple M2 Max, 12 cores. Browser: Chromium 156 (the Claude desktop
app's built-in browser, whose pane was hidden during the runs, which can
slow a page). Vite dev server on localhost. Median of 10 runs with threads,
3 without; the first run of each set is excluded. Raw data:
`web-prover/bench/apple-m2-max-browser.json`.

| Stage | 300,000 entries | 1,300,000 entries |
|---|---|---|
| List hashed and root recomputed | 0.29 s | 1.22 s |
| Proof, 12 threads (page cross-origin isolated) | 3.6 s | 3.5 s |
| Proof, 1 thread (no isolation headers) | 17.3 s | 17.0 s |
| Whole flow, 12 threads | 4.0 s | 4.8 s |
| Whole flow, 1 thread | 17.6 s | 18.4 s |
| Self-check of the proof | 22 ms | 22 ms |

The first proof a browser ever makes also pays for starting the WebAssembly
backend and downloading a 16 MB reference string. Before a warm-up was
added that made the first proof stage 22.6 s. The page now starts the
backend while the customer is reading the request, so that cost overlaps
with reading; how much of it remains visible has not been measured.

Compared with native on the same machine, the browser is about twice as slow
with threads (3.5 s against 1.8 s) and about ten times as slow without.

Against the proposed desktop targets (proof within 10 s with threads, 30 s
without): both met in this one browser.

What these figures do not cover:

- **Peak memory.** Not measured. The browser's memory API reports the
  page, not the worker that does the proving.
- **Safari, Firefox, and any phone.** Not measured.
- **A wallet's in-app browser**, the likely worst case. Not measured.
- **A real network.** The list came from localhost; 31 MB over a home
  connection is extra.
- **A foreground tab.** The pane was hidden; a visible tab may be faster.

## The derivation proof (steps 1 and 2)

Cost is linear in the candidate count. Each candidate needs a Merkle-Patricia
proof verified inside the proof (an account proof for native ETH, a storage
proof for ERC-20), and the previous set is re-hashed to chain streaks.

### Measured (ERC-20, first epoch)

Date: 2026-11-19. Machine: Apple M2 Max, 12 cores, 32 GB, macOS. SP1 6.10.0,
CPU prover, compressed proof, verified by SP1 after proving. Not included:
the Groth16 wrap, and any later epoch (no previous set to re-hash).

Input: real `eth_getProof` output for the ether.fi staked token sETHFI
(`0x86B5780b606940Eb59A062aA85a07959518c0161`, balances at slot 0) at mainnet
block 26,451,382. The token account proof is 9 nodes (3.8 KB), paid once. A
holder's storage proof is 5 nodes (about 1.95 KB); an address with no balance
is 4 nodes (about 1.86 KB).

Cycle counts, from emulation:

| Candidates | Cycles |
|---|---|
| 1 | 557,027 |
| 61 holders (all at or above 100,000 tokens) | 13,294,083 |
| 100 holders | 21,617,470 |
| 350 (100 holders + 250 addresses with no balance) | 67,329,052 |

That is about 213,000 cycles per holder, 183,000 per absent address and
345,000 fixed. Earlier versions of this document assumed 8 nodes and about
1,000,000 cycles per candidate.

Proving:

| Candidates | Settings | Result | Prove time | Peak footprint |
|---|---|---|---|---|
| 61 | Default | Verified (first attempt of the day) | 4 min 36 s | Not recorded; 11.4 GB peak resident |
| 350 | Default | Killed by the OS for memory, twice | n/a | 90 GB reported |
| 61 | Default | Stopped by a watchdog at 53 s | n/a | 26 GB within the first minute |
| 61 | One worker per stage | Stopped by a watchdog at 55 s | n/a | 26 GB within the first minute |
| 61 | One worker per stage, small shards | Verified | 6 min 54 s | 17 GB (mostly 10 to 14) |
| 350 | One worker per stage, small shards | Verified | 31 min 31 s | 19 GB (mostly 10 to 16) |
| 61 | One worker per stage, shards half that size again | Verified | 13 min 9 s | 16 GB (mostly 9 to 12) |
| 61 | `ZKPOF_PROVER_PROFILE=low-memory` (the same settings, applied by the agent) | Verified | 8 min 2 s | 17 GB (mostly 10 to 15) |
| 61 | Default workers, small shards | Stopped by a watchdog at 43 s and at 49 s | n/a | 15 GB and 23 GB when stopped |

"Footprint" is the macOS physical footprint, which includes compressed
memory. Peak resident memory was under 10 GB in the last two rows.

What the runs show:

- **Shard size decides memory.** SP1's defaults size shards for a server. With
  `ELEMENT_THRESHOLD=67108864` and `HEIGHT_THRESHOLD=1048576` (one-sixth and
  one-quarter of the defaults) memory is flat for the whole run and does not
  grow with the candidate count.
- **Worker counts alone do not.** Setting every `SP1_WORKER_NUM_*` and
  `*_BUFFER_SIZE` variable to 1 left the first-minute footprint unchanged.
- **Time is linear** with small shards: about 5.4 s per candidate on this
  machine.

"One worker per stage" above means:

```bash
SP1_WORKER_NUM_CORE_WORKERS=1 SP1_WORKER_CORE_BUFFER_SIZE=1
SP1_WORKER_NUM_SPLICING_WORKERS=1 SP1_WORKER_SPLICING_BUFFER_SIZE=1
SP1_WORKER_NUM_RECURSION_PROVER_WORKERS=1 SP1_WORKER_RECURSION_PROVER_BUFFER_SIZE=1
SP1_WORKER_NUM_RECURSION_EXECUTOR_WORKERS=1 SP1_WORKER_RECURSION_EXECUTOR_BUFFER_SIZE=1
SP1_WORKER_NUM_PREPARE_REDUCE_WORKERS=1 SP1_WORKER_PREPARE_REDUCE_BUFFER_SIZE=1
SP1_WORKER_NUM_DEFERRED_WORKERS=1 SP1_WORKER_DEFERRED_BUFFER_SIZE=1
SP1_WORKER_NUM_SETUP_WORKERS=1 SP1_WORKER_SETUP_BUFFER_SIZE=1
TRACE_CHUNK_SLOTS=2
```

The agent applies these, together with the small-shard limits
(`ELEMENT_THRESHOLD=67108864`, `HEIGHT_THRESHOLD=1048576`), when it is started
with `ZKPOF_PROVER_PROFILE=low-memory`. The profile is off by default, covers
every SP1 prover the agent and backend build, and leaves alone any of these
variables that is already set, so a single value can still be overridden. The
list lives in `crates/agent/src/prover_settings.rs`.

- **Shards smaller still do not help.** `ELEMENT_THRESHOLD=33554432` and
  `HEIGHT_THRESHOLD=524288` doubled the time and left the footprint where it
  was. About 10 GB of the footprint does not depend on shard size, so these
  settings do not make a 16 GB machine comfortable.
- **With small shards, the worker count does matter.** Default workers with
  small shards reached 23 GB within 50 seconds and were stopped twice by a
  watchdog (footprint cap 32 to 40 GB, swap growth cap 6 to 8 GB) before
  finishing, so their speed is unknown. One worker per stage is the setting
  that completes on this machine.

The later runs were made on a machine with 20 to 25 GB already in swap, so
their times are pessimistic and the watchdog stops are conservative.

Not measured:

- A worker count between one and the default.
- The Groth16 wrap of a proof made with small shards.
- An Intel or AMD laptop, and any GPU.
- A later epoch, and the native-ETH path.
- A 350-candidate list made only of holders (extrapolated: about 75M cycles).

### At mainnet scale

This does not fit the sample policies:

| Quantity | At 300,000 candidates |
|---|---|
| RPC calls per epoch | 300,000 |
| Witness size | 300,000 x ~2 KB = ~0.6 GB |
| Proving work | About 64 billion cycles, extrapolated from the measurements above. Not measured on a cluster or prover network. |
| Epoch length in `config/policies.json` | 100 blocks, about 20 minutes |

The native-ETH path takes candidates from a configured list, not the whole
chain, so real deployments would be far smaller.

## The scan proof (step 3)

The receipt scan re-hashes every receipt of every block in its range. For the
completeness claim to mean anything, the range must start at the token's
deployment or at a checkpoint whose set is itself proven. For a long-lived
token that is years of blocks, so the scan is only workable incrementally from
checkpoints.

## What would bring the numbers down

- **Accelerated crypto.** Patching in SP1's precompiled secp256k1, SHA-256 and
  Keccak would cut cycle counts for every program. The fixed recursion and
  wrap stages remain.
- **Delegated proving.** Fast, but the prover sees the user's secret key.
- **A purpose-built membership circuit.** Built for Mode A and measured on a
  desktop: see [The Mode A membership proof](#the-mode-a-membership-proof-measured).
  The phone target in Phase 17 (under ~30 s) is still unmeasured, and the
  Poseidon-tree comparison has not been run.
- **Direct state proofs.** Phase 18 (gate G2): prove one EIP-1186 path per
  user and drop the global set, trading operator cost for user cost.

## How to measure

Each host-side prover logs `total_cycles` when it executes a guest program
(`membership_prover.rs`, `derivation_prover.rs`, `scan_prover.rs`). To replace
the estimates above:

```bash
# Build the guests (needs the SP1 toolchain)
cd program-membership && cargo prove build && cd ..
cd program-solvent-set && cargo prove build && cd ..

# Membership: emulate only, prints the cycle count and public values
cargo run --release --bin zkpof-client -- prove --execute-only \
  --policy <hex32> --agent <url> --verifier <hex20> \
  --beneficiary <hex20> --deadline <block> --config-hash <hex32>

# Derivation: a real compressed proof for one candidate
cargo run --release --bin zkpof-e2e -- derivation-compressed

# Derivation over real eth_getProof output: emulate, print the cycle count
# (the fixture format is in the doc comment on execute_derivation_fixture;
# no fixture is checked in)
cargo run --release --bin zkpof-e2e -- derivation-execute \
  <fixture.json> <threshold_wei> [count] [offset]

# The same, plus a real compressed proof, with the low-memory profile
ZKPOF_PROVE=1 ZKPOF_PROVER_PROFILE=low-memory \
  cargo run --release --bin zkpof-e2e -- derivation-execute \
  <fixture.json> <threshold_wei>
```

Record wall-clock time, peak memory and cycle count per stage, on named
hardware, and update the tables here.
