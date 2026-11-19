# Mode A membership circuit

A small Noir circuit that proves: *a wallet authorised this specific request,
and its address is in the published solvent set with a sufficient streak*.
The wallet signs an ordinary EIP-712 message; no key is exported. The public
key, address, signature, position in the set and exact streak stay private.

There is **no nullifier**, so there is no uniqueness: one wallet can qualify
several accounts. That is the Mode A contract, not an omission.

The Rust reference is [`crates/modea-core/src/mode_a.rs`](../../crates/modea-core/src/mode_a.rs)
(`execute_mode_a_statement`). The circuit and the reference must accept
exactly the same witnesses.

## Statement

| Input | Visibility | Encoding |
|---|---|---|
| `pk_x`, `pk_y` | private | 32 bytes each, big-endian |
| `signature` | private | `r ‖ s`, 64 bytes, `s` low |
| `streak` | private | `u32` |
| `leaf_index` | private | `u32`, must be `< 2^depth` |
| `depth` | private | `u8`, must be `<= 24` |
| `siblings` | private | 24 digests, each eight big-endian `u32` words, leaf to root |
| `request_digest` | public | two 128-bit limbs `[hi, lo]` |
| `solvent_set_root` | public | two 128-bit limbs `[hi, lo]` |
| `min_streak` | public | `u32` |

Constraints:

1. `signature` verifies under `pk` for `request_digest` (secp256k1 ECDSA).
2. `address = keccak256(pk_x ‖ pk_y)[12..32]`.
3. `streak >= min_streak`.
4. `leaf = SHA256("zkpof-solvent-leaf-v2" ‖ address ‖ streak_be4)`.
5. Folding `leaf` with `siblings[..depth]`, ordered by the bits of
   `leaf_index`, gives `solvent_set_root`.
6. `depth <= 24`, and every bit of `leaf_index` at or above `depth` is zero.

The circuit does not hash the request. The relying party recomputes the
EIP-712 digest from the request it issued and supplies it as the public input.

The public inputs on the wire are five 32-byte big-endian field elements:
`digest_hi, digest_lo, root_hi, root_lo, min_streak` (160 bytes).

### Things worth knowing

- **All 24 levels are always hashed.** Levels at or above `depth` are
  computed and discarded, so their siblings cannot affect the result. A
  single-entry set has depth 0 (root = leaf).
- **Stricter than `merkle::verify_proof`.** The existing Rust verifier ignores
  index bits above the path length; the circuit and the Mode A reference
  reject them.
- **`leaf_index` is not always unique.** Where the tree duplicates the last
  node of an odd level, a node is its own sibling, so the left/right bit at
  that level is free. Both encodings prove the same leaf, and the index is
  private, so nothing is gained by it. A "swapped sibling order" test is
  therefore not always a negative test; the vectors let the reference decide.
- **The `depth <= 24` assertion is not needed for soundness** (a larger depth
  behaves as 24). It is kept so the circuit and the reference agree.
- **No unconstrained code in this package.** SHA-256 and Keccak-256 are
  written for their fixed input sizes directly on the `sha256_compression`
  and `keccakf1600` black boxes, so all padding is constant and there are no
  external dependencies. The "malicious hint" class of negative test
  therefore has nothing in this package to target; the stdlib decompositions
  used (`to_be_bytes`, `to_le_bits`) constrain their own outputs.
- **What the ECDSA black box enforces** was tested at both levels. The
  vectors run Noir's witness solver; a malicious prover bypasses the solver,
  so `scripts/bb_tamper.py` rewrites solved witnesses and requires the pinned
  Barretenberg to end without a valid proof. High-`s`, `r = 0`, `s = 0`,
  flipped signature bits and a flipped public-key bit are all rejected.
- **`bb verify` accepts public inputs that are not reduced** (a word plus the
  BN254 modulus still verifies). The verifier service is unaffected because
  it builds the public inputs itself from the request it stored. Anything
  else that feeds prover-supplied public inputs to Barretenberg must reject
  non-canonical words first; `ModeAPublicInputs::decode` does.

## Toolchain

Pinned in [`toolchain.env`](toolchain.env). `crates/modea-toolchain` refuses
to run any other version.

> `bb` is also the name of the Babashka interpreter and is often earlier on
> `PATH`. Barretenberg is `~/.bb/bb`. The Rust wrapper never searches `PATH`
> for it; override with `ZKPOF_BB` / `ZKPOF_NARGO`.

Proving uses UltraHonk in its zero-knowledge flavour, which is this
Barretenberg's default; `--disable_zk` is never passed. A ZK proof for this
circuit is 16,256 bytes and a non-ZK one is 14,624, and the verifier rejects
anything that is not the ZK size. `non_zk_proof_is_rejected` asserts both the
length gate and Barretenberg's own rejection.

`vk/vk` is the committed verification key. A test fails if it is not exactly
what the pinned tools derive from the sources. After changing the circuit:

```bash
nargo compile && ~/.bb/bb write_vk -b target/zkpof_membership.json -o vk
```

## Tests

Build the tools once:

```bash
cargo build --release -p zk-pof-modea-toolchain
```

| What | Command |
|---|---|
| Reference vectors (valid, invalid, must-still-accept) | `./target/release/zkpof-modea-vectors run` |
| Regenerate the vectors (deterministic) | `./target/release/zkpof-modea-vectors gen` |
| Negative controls: weaken a copy of the circuit, expect the vectors to catch it | `python3 circuits/membership/scripts/negative_controls.py` |
| Differential fuzz against the reference | `./target/release/zkpof-modea-vectors fuzz --count 10000 --seed 1` |
| Proof round trips, tampered public inputs, ZK asserted, vk reproducible | `cargo test --release -p zk-pof-modea-toolchain` |
| Barretenberg's constraints reject tampered witnesses | `python3 circuits/membership/scripts/bb_tamper.py` |
| Whole-flow benchmark | `python3 circuits/membership/scripts/bench_flow.py --entries 1300000` |

The four kinds of negative test and where each lives:

| Kind | Must fail at | Where |
|---|---|---|
| Invalid witness | proving (witness solving) | `vectors/vectors.json`, kind `invalid_witness` |
| Tampered public input | verification | `crates/modea-toolchain/tests/proof_roundtrip.rs` |
| Unauthorised request | the server | `crates/modea-verifier/tests` |
| Malicious hint | proving | not applicable: no unconstrained functions here |

Vectors of kind `must_still_accept` assert the opposite direction: a fresh
request signed again is a valid new proof, and sibling values beyond the
active depth have no effect.

## Measured (Apple M2 Max, 12 cores, macOS; 10 runs each, median / 90th percentile)

Raw results are in [`bench/`](bench/). Zero-knowledge on. "Cold" downloads
the snapshot over local HTTP into an empty cache; "warm" reads the cache.
Wallet signing is a human step and is not included.

| | 300,000 entries | 1,300,000 entries |
|---|---|---|
| Snapshot size | 7.2 MB | 31.2 MB |
| Snapshot available, cold | 4 / 4 ms | 13 / 14 ms |
| Root and path, one pass | 155 / 156 ms | 698 / 703 ms |
| Witness generated (`nargo`) | 102 / 103 ms | 106 / 108 ms |
| Proof generated (`bb`) | 1,668 / 1,689 ms | 1,832 / 1,864 ms |
| Whole flow, cold | 2.01 / 2.03 s | 2.74 / 2.78 s |
| Whole flow, warm | 1.99 / 2.02 s | 2.53 / 2.56 s |
| Peak memory (largest process) | 577 / 579 MB | 581 / 589 MB |
| Verification (`bb verify`, whole process) | 35 / 39 ms | 35 / 37 ms |

Circuit: 253,859 gates. Proof: 16,256 bytes. Public inputs: 160 bytes.

The download is from localhost, so the cold figure excludes real network
time: 31 MB takes as long as the customer's connection takes. Not measured:
an x86 Linux machine, any phone, behaviour after many repeated runs.

### Poseidon2 tree, for comparison

Swapping only the leaf and node hashes for a Poseidon2 permutation (signature
check and Keccak address unchanged) gives **61,586 gates** against 253,859.
That is a gate count from an experiment, not a design: no reference tree
exists, so no witness could be built and proving time was not measured. With
SHA-256 already at about 2 s, the saving matters mainly for phones. Adopting
it needs the operator's derivation proof to bind a second root, which changes
that program and its verification key; that cost has not been estimated.

## Open items

- **Independent review.** A second reader (an AI sub-agent given only the
  code) went through the soundness checklist and found no break. That is not
  a substitute for a cryptographer who did not write the circuit.
- **Barretenberg's gadgets were not read.** In particular, whether the ECDSA
  gadget checks that the public key is on the curve, as opposed to merely
  failing to verify, is unestablished. The exposure is narrow: the leaf is
  the keccak of the same key bytes, so an off-curve "key" only helps someone
  who funds the address derived from it, where the funds are unspendable.
- **A digest at or above the group order** (probability about 2^-128 for a
  keccak output) is accepted by Barretenberg and the Rust reference but
  crashes the witness solver. An honest prover would see an error, not a
  forgery.
- **The standalone prover needs `nargo` and `bb` installed.** It shells out
  to both. Linking the witness solver and prover into one binary is what
  makes it a product.
