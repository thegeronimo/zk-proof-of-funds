# Policy console

The screens where the registry owner creates and manages policies. Built from
the "Policy creator console" design. Code is in `web/src/console/`.

It reads and writes `PolicyRegistry` directly from the owner's wallet and
reads published lists from `SolventSetOracle`. It does not use the agent's
HTTP API. Anyone can view; the registry refuses writes from any wallet but
its owner, and the screens say so before a transaction is attempted.

Status: protocol simulation, like the rest of the project. Tried by hand in
one browser against a local Anvil chain with a development wallet. Not tried
with a real wallet extension or on a public network.

## Screens

| Route | What it does |
|---|---|
| `/console/policies` | Every policy the console can find, with its status |
| `/console/policies/new` | The form, then a review step, then one transaction |
| `/console/policies/new?from=<id>` | The same form, prefilled, for a new version |
| `/console/policies/<id>` | Published lists, the IDs a bank needs, and the manage actions |
| `/console/policies/<id>/edit` | Edit a policy that is not yet locked |

## Turning it on

The console is not in the main navigation and is absent unless the build
sets `VITE_ENABLE_POLICY_CONSOLE=1`, the same treatment as the operator
console.

| Variable | Meaning |
|---|---|
| `VITE_ENABLE_POLICY_CONSOLE=1` | Expose the routes above |
| `VITE_POLICY_REGISTRY_ADDRESS` | The registry. Required |
| `VITE_ORACLE_CHAIN_ID` | The chain the registry and oracle are on. Defaults to 1 |
| `VITE_ORACLE_ADDRESS` | The `SolventSetOracle`. Without it, lists are not shown |
| `VITE_POLICY_REGISTRY_DEPLOY_BLOCK` | Where to start searching for `PolicyCreated`. Without it, on a public network, only policies in `config/policies.json` and ones this browser created or opened are listed |
| `VITE_DEV_WALLET=1` | Dev server only: adds a wallet backed by Anvil's unlocked accounts. `?devAccount=1` connects as the second account, to see the view-only state |

## Trying it locally

```bash
anvil
```

```bash
cd contracts && DEPLOYER_PRIVATE_KEY=<anvil account 0 key> forge script script/Deploy.s.sol --rpc-url http://127.0.0.1:8545 --broadcast
```

```bash
cd web && VITE_ENABLE_POLICY_CONSOLE=1 VITE_DEV_WALLET=1 VITE_ORACLE_CHAIN_ID=31337 VITE_POLICY_REGISTRY_ADDRESS=<registry> VITE_ORACLE_ADDRESS=<oracle> npm run dev
```

Then open `/console/policies` and press "Connect development wallet".

## Where the screens differ from the design, and why

The design was drawn before the contract was read closely. The screens
follow the contract.

- **Turning off a locked policy is permanent.** After the first list,
  `updatePolicy` refuses any change to `active`. The design listed on/off as
  changeable at any time. The confirmation says it cannot be undone.
- **"Backed by a zero-knowledge proof" is an expectation, not a rule.**
  `SolventSetOracle.publishRoot` accepts an unproven list from the publisher
  whatever the policy's `trustedMode` says. So the form calls it what the
  policy expects, and every list in the table is labelled from its own
  on-chain provenance.
- **The first check is a block number.** `startBlock` is part of the rule's
  fingerprint. Left empty, it is the current block at the moment the owner
  confirms, and the review step shows the number.
- **Token policies need one more step from the publisher.** The publisher
  address must call `setBalanceSlot` on the oracle before the first list.
  The review step and the downloaded settings file say so.
- **Two advanced settings are named for what the contract does with them.**
  `maxBlockAge` is shown as the publishing deadline: since the 2026-07
  review it bounds how long after a check window closes a proven list may
  still be published, not the age of a balance reading. The registry's
  `scope` string is shown as a plain label: it is part of the fingerprint,
  but the list contract takes identity scope from its own `scopeHashOf`.
- **The third tile says when the next check window closes**, not when a list
  can be published. A proven list must wait for the window to close; one the
  publisher merely asserts need not.
- **The fee is estimated, or the screen says it could not be.**
- **A new version has no on-chain link to the old one.** It is a separate
  policy with its own ID and `version + 1`.
- **Policy IDs are random 32 bytes**, shown on review and editable under
  Advanced settings.
- **The rule fingerprint shown to banks is the oracle's `policyConfigHash`**
  (the registry's hash plus scope, balance slot and completeness), because
  that is what each list pins. Without an oracle configured, it falls back
  to the registry's `configHash`.

## Files

| File | Holds |
|---|---|
| `policyModel.ts` | Amount parsing, wording, validation, the struct sent to the registry, the publisher export. No React, no network |
| `registry.ts` | Reads, policy discovery, and the simulate-then-send write path |
| `shell.tsx` | The shared context and the pieces used on more than one screen |
| `PolicyConsole.tsx` | The top bar and the routes |
| `PolicyList.tsx`, `PolicyForm.tsx`, `PolicyDetail.tsx` | The screens |
| `console.css` | Styles, taken from the design |

The console's typefaces come from Google Fonts and are requested only when
the console is opened, so the rest of the app never contacts that host.

## Not built

- Pausing publication and withdrawing a single list (`setPublicationPaused`,
  `revokeRoot` on the oracle). Both are owner actions with no screen yet.
- The publisher's one-time oracle settings (balance slot, scope hash,
  completeness). They belong to the publisher address, not the owner.
- Automated tests. `policyModel.ts` holds the logic and has no network or
  React dependency, so it is the place to start.
