# zk-pof-modea-verifier

Relying-party ("bank") verifier service for Mode A membership proofs. It
issues one-time EIP-712 proof requests to authenticated customer accounts and
verifies the zero-knowledge proofs that come back. Verification is off-chain:
the service runs the pinned Barretenberg verifier against the verification key
embedded in `zk-pof-modea-toolchain`.

The service never receives anything about the customer's wallet. Its only
inputs are the request it issued itself and an opaque proof; there is no
address field in any type, table, log line or response. Proof bytes are never
logged or returned (only their length is logged).

**No uniqueness.** Mode A has no nullifier. The same wallet can qualify any
number of accounts, and this service cannot tell (see the
`same_wallet_can_qualify_a_second_account` test). Nothing here attempts to
add uniqueness; a use case that needs it needs a different mode.

## Run

```
cargo run -p zk-pof-modea-verifier -- crates/modea-verifier/config.example.json
# or ZKPOF_MODEA_VERIFIER_CONFIG=<path>
```

Needs the pinned `nargo` and `bb` (`ZKPOF_NARGO` / `ZKPOF_BB`, or the
installers' default locations). The binary is demo wiring: see "Not done".

Config (`config.example.json`): `relying_party`, `chain_id`, `oracle`,
`sqlite_path`, `bind`, `roots_file`, `request_ttl_secs`, `tiers[]`
(`action`, `policy_id`, `policy_config_hash`, `min_streak`, `min_provenance`
= `operator_asserted` | `balances_proven` | `range_scan_proven`,
`grant_ttl_secs`), and optionally `approved_statements` to override the
compiled-in table. `tiers` may be empty: staff then add the first
requirement through the staff API. Roots file (`roots.example.json`): `head_block` and
`roots[]` of `RootRecord`.

## API

All endpoints are for the bank's own authenticated frontend. The caller's
account comes from an `Authenticator` (`src/http.rs`). The demo binary uses
`DemoHeaderAuthenticator`, which trusts an `x-account-id` header: a stand-in,
not authentication. The request's 32-byte `account` field is
`SHA-256(account id)`.

Set `ZKPOF_MODEA_BACKEND_TOKEN` whenever the service can be reached by
anything other than the bank's own server. The customer routes then refuse
any call without `Authorization: Bearer <that token>`
(`BackendTokenAuthenticator`); the account still comes from `x-account-id`,
which only the bank's server is in a position to know. Without the variable,
anyone who can reach the port can act as any account.

| Endpoint | Body | Success |
|---|---|---|
| `POST /v1/requests` | `{"action": "card-tier:gold"}` | `{"request": ProofRequest, "typedData": <eth_signTypedData_v4 payload>, "digest": "0x…", "statementVersion": 1, "proofSystem": "ultra_honk_zk"}` |
| `POST /v1/proofs` | `{"challenge": "0x…", "proof": "0x…", "publicInputs": "0x…"?, "action": "…"?}` | `{"grant": {id, action, policyId, epoch, grantedAt, expiresAt, status}}` |
| `GET /v1/grants` | – | `{"grants": [...]}`, `status` is `active` or `expired` (expired grants are kept) |

Errors: `{"error": {"code": "<stable code>", "message": "…"}}`. Codes are in
`src/error.rs` (`VerifyError::code`): `unauthenticated`, `bad_request`,
`unknown_action`, `unknown_challenge`, `challenge_wrong_account`,
`challenge_used`, `challenge_expired`, `action_mismatch`,
`wrong_relying_party`, `wrong_eligibility_source`, `policy_mismatch`,
`policy_config_mismatch`, `streak_below_tier`, `statement_not_approved`,
`root_not_found`, `root_changed`, `root_revoked`, `root_expired`,
`root_not_final`, `provenance_too_low`, `public_inputs_mismatch`,
`proof_malformed`, `proof_invalid`, `internal`.

## Checks on proof submission

All in `Verifier::submit_inner` (`src/service.rs`) unless noted, in this
order. Cheap checks run before proof verification; the challenge is consumed
only after the proof verified.

| Area | Check | Where | Code |
|---|---|---|---|
| Challenge | exists; issued to this authenticated account | `submit_inner`; repeated as `account = ?` in the consuming `UPDATE` (`Store::consume_and_grant`) | `unknown_challenge`, `challenge_wrong_account` |
| Challenge | unused | `submit_inner` fast path; authoritative in `consume_and_grant` (`used_at IS NULL`) | `challenge_used` |
| Challenge | unexpired, Unix time from the injected `Clock` (`now > expiry` rejects) | `submit_inner` | `challenge_expired` |
| Proof | approved proof system (`ultra_honk_zk`), statement version, public-input schema, bb version and vk SHA-256 for the request's stored statement version | `ToolchainIdentity::check_approved` (`src/config.rs`), called at startup in `Verifier::new` and on every proof | `statement_not_approved` |
| Authorisation | relying party; claimed action equals the stored request's; action has a tier | `submit_inner` | `wrong_relying_party`, `action_mismatch`, `unknown_action` |
| Eligibility source | request's chain id and oracle equal config; the root entry was read from that chain and oracle | `submit_inner`, `check_root` | `wrong_eligibility_source` |
| Policy | request's policy id is the tier's; root entry's `policy_config_hash` equals the tier's pin | `submit_inner`, `check_root` | `policy_mismatch`, `policy_config_mismatch` |
| Streak | request `minStreak` ≥ tier `min_streak` | `submit_inner` | `streak_below_tier` |
| Root | re-read from the `RootSource` now: exists for the stated epoch, not revoked, at accepted finality, not expired, equals the request's `solventSetRoot` | `check_root`, `submit_inner` | `root_not_found`, `root_revoked`, `root_not_final`, `root_expired`, `root_changed` |
| Provenance | entry provenance ≥ tier minimum (`operator_asserted` < `balances_proven` < `range_scan_proven`) | `check_root` | `provenance_too_low` |
| Request | public inputs recomputed from the stored request (`request.public_inputs()`); if the client sent `publicInputs` they must be byte-equal | `submit_inner` | `public_inputs_mismatch` |
| Proof | exactly the ZK-flavour length; verifies under the embedded vk for the recomputed public inputs | `submit_inner` → `Toolchain::verify_mode_a` | `proof_malformed`, `proof_invalid` |
| Persistence | challenge consumption and grant insert in one `BEGIN IMMEDIATE` SQLite transaction; `grants.challenge` is also `UNIQUE` | `Store::consume_and_grant` (`src/store.rs`) | `challenge_used` |

Root expiry mirrors `SolventSetOracle.verifyMembership`: `validUntil` is a
**block number**, and a root is expired when `head_block > valid_until`
(`RootSource::head_block` stands in for `block.number`). It is not compared
with wall-clock time.

The same root checks (except "equals the request's root") run at issuance, so
a request is never issued against a root that could not be verified.

A grant records its own `expires_at = granted_at + grant_ttl_secs`. A proof,
request or root expiring or being revoked afterwards does not change a grant.

The approved-statement table (`builtin_approved_statements`) holds literal
values for the bb version and vk hash. That is deliberate: it is an
independent pin compared with what the linked toolchain crate embeds, so a
circuit or Barretenberg change must be approved here before the service will
start.

## Lists from a signed log

Set `"list_source": "signed_log"` and either `"log_file"` (a local file) or
`"log_url"` (a web address, read by `HttpListLog`) in the config, and put the
publisher key's address in `"oracle"`. The service then reads lists from a
publisher-signed log (`SignedLogRootSource`) instead of the roots file. Every
check below is unchanged; three things differ:

- With `log_url`, one download is reused for `log_cache_secs` (default 2):
  that is the longest a withdrawal can go unnoticed. A download that fails,
  times out or exceeds 16 MiB refuses the request; the service never falls
  back to an older copy. The log's host must be up before the service starts.
- `valid_until` is unix seconds, compared with the service clock. The staff
  overview reports `"listClock": "unix"`.
- Every list is `operator_asserted`.
- A log that fails any rule, or no longer contains what was read earlier,
  refuses every request and proof with `internal`.

See [docs/SIGNED_LISTS.md](../../docs/SIGNED_LISTS.md).

## Staff API

For the bank's own staff console ([docs/BANK_CONSOLE.md](../../docs/BANK_CONSOLE.md)),
in `src/staff.rs`. Mounted only when `ZKPOF_MODEA_STAFF_TOKEN` is set; every
route needs `Authorization: Bearer <token>`. The token is a stand-in for a
real staff sign-in. The routes are under `/staff/v1/`, not `/v1/`, so a
frontend that proxies `/v1/*` from customers' browsers does not expose them.

| Endpoint | What |
|---|---|
| `GET /staff/v1/overview` | Relying party, chain, oracle, request lifetime, head block, the pinned statement |
| `GET /staff/v1/policies` | The latest root of each policy the `RootSource` can see, on the configured chain and oracle |
| `GET /staff/v1/requirements` | Every tier: the config file's and the ones staff added, each with its latest root, why it cannot be used right now (a code, or null) and counts |
| `POST /staff/v1/requirements` | Add a tier: `{action, label, policyId, policyConfigHash, minStreak, minProvenance, grantTtlSecs}`. The policy must have a root, and `policyConfigHash` must be that root's |
| `DELETE /staff/v1/requirements/:action` | Remove a tier staff added. Config-file tiers cannot be removed here. Grants already given are kept; outstanding requests for it fail with `unknown_action` |
| `GET /staff/v1/checks?limit=` | Issued requests, newest first, with status `confirmed`, `refused`, `waiting` or `expired`. Also `turnedAway`: customers refused a request, newest first, each with account reference, action, reason code and time |
| `GET /staff/v1/checks/:challenge` | One request, every submission against it, its tier and the root as it is now |

Tiers staff add live in the `requirements` table. A tier is looked up in the
config file first, then there; a stored tier whose action the config file
also defines is ignored.

Every call to `submit_proof` by an authenticated account writes one row to
`attempts`: challenge, account field, outcome (`granted` or the error code)
and time. Nothing from the proof is stored. A submission the HTTP layer
rejects first (unreadable body, bad hex, wrong `statementVersion`) never
reaches `submit_proof` and is not recorded. Failing to write the row is
logged and does not change the outcome. The account shown to staff is the
32-byte account field (SHA-256 of the account id), not the id.

A request the service refuses to issue has no challenge, so it is written to
`turned_away` instead: account field, action, reason code and time. Only for
an action that is a requirement, so `unknown_action` is not recorded and the
stored action is never caller-chosen text. Each requirement's `counts` carry
`turnedAway`.

## Not done

- **On-chain `RootSource`.** Only `StaticRootSource` (JSON file / in-memory)
  exists. Production must read `SolventSetOracle.getSetEntry` at an accepted
  finality depth; see the note on the `RootSource` trait in `src/roots.rs`.
- **Customer authentication.** `DemoHeaderAuthenticator` is a stand-in.
- No rate limiting, no pruning of expired unused challenges, no grant
  revocation endpoint, no TLS.
- **Staff authentication.** One shared bearer token: no accounts, no roles,
  no record of who added or removed a tier.
- The `attempts` and `turned_away` tables grow without bound, and an
  authenticated account can add rows to them at will (there is no rate
  limiting).
- Verification shells out to `bb`, and `Toolchain::locate()` also requires
  `nargo` to be installed even though the verifier never compiles a circuit.
- Only one statement version can be verified by a given build (the toolchain
  embeds a single verification key).

## Tests

`cargo test --release -p zk-pof-modea-verifier`. The tests generate real
proofs with the pinned toolchain and fail if it is missing.
