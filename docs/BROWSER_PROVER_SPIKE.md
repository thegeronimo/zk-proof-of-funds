# Implementation plan: browser prover spike for Mode A

19 November 2026. Revised the same day to follow the flow design.

Design: [Browser prover: proof of funds flow](https://claude.ai/artifact/Dqrw46y6WwvtL9jHU2jZz7)

## Outcome (19 November 2026)

The spike was run as far as one desktop machine allows. Code is in
[`web-prover/`](../web-prover/README.md).

**Answers to the four questions**

1. **Speed.** In Chromium on an Apple M2 Max: about 3.5 s to prove with
   threads and 17 s on one thread; whole flow 4.8 s and 18.4 s at
   1.3 million entries. Both inside the proposed desktop targets.
2. **Memory.** Not answered. The browser's memory figure covers the page,
   not the worker that proves. No phone was available.
3. **SHA-256 or Poseidon2.** On desktop the single-thread fallback is
   acceptable with the SHA-256 tree, so step 7 was not run. The question
   stays open for phones.
4. **Can the designed flow be built without weakening the boundary?** Yes
   for the list check, the eligibility check and proving. The return to the
   bank works but rests on a link field that is not signed. A review found
   one hole that is now closed and one that cannot be closed in Mode A; both
   are below.

**What was done, by step**

| Step | Result |
|---|---|
| 1 Proving core | Done. A proof made with the browser libraries is accepted by native `bb verify`; digest, public inputs, list root and path match values written by the Rust reference |
| 2 Designed flow | Done: five screens, the "something is off" states, expiry at every stage, phone-width layout. Only the development-key wallet and the injected-wallet code path exist; mobile and hardware wallets are shown as unavailable |
| 3 Threads and fallback | Done and measured, both modes |
| 4 Wallet compatibility | **Not done.** No wallet extension was available to test with. The injected-wallet path is written and untested |
| 5 Return path | Prototyped. Redirect with the proof in the URL fragment works in Chromium: about 44,000 characters. Not tested in other browsers. Download works as the fallback |
| 6 Measure | Done for one desktop browser. Safari, Firefox, phones, in-app browsers and memory are not done |
| 7 Poseidon2 | Not run; not called for by the desktop result |

A full round trip was run by hand once: demo bank issues a request, the
page confirms the list, a development key signs, the proof is built in the
browser, sent back, and the real Rust verifier grants the tier. The wallet
address appeared in no server log.

**What building it taught**

- **The first proof is the slow one.** Starting the WebAssembly backend and
  downloading a 16 MB reference string made a first proof take 22 s. The
  page now starts both while the customer reads the request.
- **Hash the list once.** The first version hashed 1.3 million entries
  twice. Keeping the tree in memory (about 83 MB in the worker) removed
  the second pass.
- **The browser's own SHA-256 is unusable here.** One call per hash would
  take about 24 s for the list; a plain TypeScript implementation takes 1.2 s.
- **The list's source must be pinned by the prover, not the link.** As first
  built, the link named the contract the "published list" was read from. A
  relying party could deploy its own contract, publish a list containing
  the target wallet and padding, and have the page report that it matched.
  The page now accepts only contracts in a build-time allowlist, and checks
  the published member count against the downloaded list. The desktop CLI
  has the same exposure and prints the contract address without checking
  it; that is still to fix.
- **A relayed request cannot be stopped in Mode A.** A genuine customer can
  obtain a request for their own account and get someone else to prove it.
  Every check passes, and the bank grants the first customer's account. The
  account in the request is an opaque value the wallet cannot interpret and
  there is no uniqueness. Showing who is asking and for what, binding
  requests to a live session and signing the return origin all help; none
  removes it.
- **Third parties.** The page loads fonts from Google and the reference
  string from `crs.aztec.network`. Neither learns anything about the
  wallet, but both should be self-hosted.

**Decision, from the table at the end of this plan:** the desktop targets
are met with and without threads, so the browser prover can be built on the
SHA-256 tree. Phones are undecided until measured.

**Still needed before this is more than a prototype**

- Test with real wallets, in Safari and Firefox, on phones and in a
  wallet's in-app browser, including the long return link.
- Measure memory.
- An automated in-browser test of the flow. Today that is unit tests of the
  state machine plus one manual run.
- Apply the contract allowlist to the desktop CLI.
- The product decisions listed at the end of this plan, plus one new one:
  which contracts the prover trusts.

## Goal

Find out whether the Mode A proof can be generated in a web browser fast
enough, and in little enough memory, to be the default way a customer
proves, and whether the designed flow holds up when it is real. The output
is a working prototype of that flow, a set of measurements and a decision.
It is not a product.

The spike answers four questions:

1. How long does proving take in a browser, with threads and without?
2. Does it fit in memory on a desktop browser and on a phone browser?
3. Is the single-thread fallback acceptable with the SHA-256 tree, or does
   it need the smaller Poseidon2 circuit?
4. Can the flow as designed be built without weakening the privacy
   boundary? The design raises three points the first plan did not cover:
   checking the list before a wallet is connected, checking eligibility
   before signing, and getting the proof back to the bank.

## What is already known

- Native, on an Apple M2 Max: about 1.8 s to prove, 0.6 GB peak, 253,859
  gates. See [PERFORMANCE.md](PERFORMANCE.md).
- The browser packages exist at the pinned versions: `@noir-lang/noir_js`
  1.0.0-beta.15 and `@aztec/bb.js` 3.0.0-nightly.20251104. The same
  compiled circuit and verification key can be used unchanged.
- A Poseidon2-tree variant of the circuit is 61,586 gates. Only the gate
  count is known; no proof of it has been timed.

Nothing about browser speed or memory has been measured.

## What the design changes

| Design decision | What it requires |
|---|---|
| Screen 1 shows "matches the list published on Ethereum" before any wallet is connected | The page reads the published root itself, through an RPC endpoint that is not the bank's and not the wallet's. Whose endpoint is an open question below |
| Screen 3 confirms "this wallet is on the list" before asking for a signature | The whole list must be downloaded and searchable by the time the wallet connects, so the download starts on screen 1. The address comes from the wallet connection, not from the signature |
| Screen 4 lists the download as already done | Same prefetch. The list is cached in the browser for a retry |
| Screen 4 ends with "checking the proof" | The page verifies its own proof with `bb.js` before offering to send it |
| Screen 5 keeps the proof on the device until the customer presses send | A defined way back to the bank. See step 5; this is the least settled part |
| Three wallet types on screen 2 | Only the browser-extension wallet is real in the spike. Mobile and hardware wallets are shown but not wired |
| "Few wallets qualify" warning | Count of entries meeting the minimum streak, already computed in the same pass as the Merkle path. Threshold 100, as in the desktop prover |
| "List does not match" hard stop | No path forward from that screen, and no wallet connection before the check passes |
| A countdown to expiry on screens 1 and 5 | Requests last 10 minutes. Download, signing and proving must all fit, on a phone, in single-thread mode |
| Screen 4 says "about [TIME ON THIS DEVICE]" | The spike's measurements supply this figure |

## Scope

| In | Out |
|---|---|
| The five designed screens and the three "something is off" states, working | Visual polish beyond the design |
| Browser-extension wallet signing | WalletConnect and hardware wallets (shown, not wired) |
| Threads on, and the single-thread fallback | Hosting on IPFS |
| Desktop Chrome, Safari, Firefox; one iPhone, one Android phone | Changing the operator's derivation proof |
| A wallet's in-app browser, as the likely worst case | A production return path agreed with a real bank |
| SHA-256 circuit, then the Poseidon2 variant for comparison | Changing the circuit or the request's signed fields |

The circuit and the signed request stay exactly as they are. The verifier
service may need small additions for the return path (step 5).

## Steps

### 1. Proving core, no interface (about 2 days)

- New package `web-prover/`, separate from `web/`, servable from its own
  origin and never from the relying party's site.
- Compile the circuit once at build time and ship the compiled JSON. No
  compiler runs in the browser.
- In a Web Worker: parse the snapshot, recompute the root, find an address,
  build the path, count eligible entries, generate the witness with
  `noir_js`, prove and self-verify with `bb.js`.
- Root-and-path code: port to TypeScript with WebCrypto SHA-256, or compile
  `crates/modea-core` to WebAssembly. Measure both on a 1.3 million entry
  set and keep the faster.
- Store the downloaded snapshot in the browser, keyed by policy, epoch and
  root, only after its recomputed root matches.

**Check:** a proof made in the browser is accepted by the existing
`zkpof-modea-verifier` and by `bb verify` with the committed key.

### 2. The flow as designed (about 3 days)

Build the screens from the design, on the core from step 1.

- **Review.** The request arrives in the URL fragment, so it is never sent
  to the prover's server. On load: read the published root, start the
  snapshot download, show the countdown. "Connect wallet" stays disabled
  until the root check passes.
- **Connect.** Extension wallet only. The other two options are present
  and marked as not available in the prototype.
- **Sign.** Look the connected address up in the downloaded list, on the
  device, before prompting. Show the message preview from the same typed
  data the wallet will display.
- **Build the proof.** The four stages report real progress from the
  worker. Announce stage changes to screen readers and respect reduced
  motion.
- **Proof ready.** Proof held in memory; "Download the proof file" works;
  "Send" is wired in step 5.
- **States.** Wallet not on the list; few wallets qualify; list does not
  match; request expired.
- Works at phone width, as drawn.

**Checks, carried over from the desktop prover's tests:**

- Record every network request the page makes during a full run. None may
  contain the address, public key, signature or any Merkle sibling.
- The page makes no request to the relying party's origin before "Send".
- With a list that does not match the published root, no wallet prompt
  can be reached.

### 3. Threads and the fallback (about 1 day)

- Serve with `Cross-Origin-Opener-Policy: same-origin` and
  `Cross-Origin-Embedder-Policy: require-corp`.
- Detect at run time whether isolation was granted. Use all cores if so,
  one thread if not, and a switch to force either.
- Confirm the cross-origin requests still work with isolation on: the
  snapshot download and the RPC read of the published root.

### 4. Wallet compatibility (about 1 day)

- Connect and sign with two extension wallets from the launch list, with
  isolation headers on.
- Try one pop-up based wallet, to see whether isolation breaks it.
- Confirm what the wallet actually displays for the typed data matches the
  preview on screen 3.

### 5. Getting the proof back to the bank (about 1 day)

The design assumes one button sends the proof. Three facts make this less
simple than it looks:

- The bank's verifier needs to know which logged-in customer is submitting.
  A request made from the prover's origin does not carry the bank's session.
- The isolation headers from step 3 cut the link back to the window that
  opened the page, so the usual "post a message to the opener" is not
  available.
- The request has no return address field, and a return address supplied
  outside the signed request could be swapped by an attacker.

Prototype and compare:

- **Redirect back with the proof in the URL fragment.** The customer lands
  on the bank's own page, already logged in, and that page submits the
  proof. A 16 KB proof is about 32,000 characters; test that this length
  survives in every target browser.
- **Download and upload.** Always works, worse experience. Kept as the
  fallback either way.

Decide which fields describe the return address and whether they belong in
the signed request. Adding one is a change to the request schema, so it is
a decision, not something the spike makes on its own.

### 6. Measure (about 2 days)

For each browser and device, 10 runs each, median and 90th percentile:

- root check; snapshot download and parse; path build; witness; proof;
  self-check
- time from page load to "proof ready" with a wallet that signs promptly
- peak memory of the tab
- threads on and threads off
- set sizes of 300,000 and 1,300,000 entries

Devices: the M2 Max already used, one mid-range Windows or Linux laptop,
one recent iPhone, one mid-range Android phone. On each phone, also the
in-app browser of one wallet from the launch list.

Record what happens on failure: out of memory, tab killed, or a clean
error. Write results into [PERFORMANCE.md](PERFORMANCE.md) next to the
native figures, and put the measured time into screen 4's copy.

### 7. Poseidon2 comparison (about 2 days, only if step 6 says it matters)

Run this if single-thread proving is too slow or memory is too tight on
phones. Skip it if the SHA-256 circuit already meets the targets.

- Add a Poseidon2 leaf and node hash to the Rust reference so a real
  witness can be built.
- Time the whole flow, not just the proof. Building the path over
  1.3 million entries needs about 2.6 million Poseidon2 hashes in the
  browser with no hardware acceleration, and that may give back part of
  the saving. It also lengthens the wait on screen 3, where the customer
  is waiting to learn whether their wallet qualifies.
- Estimate the operator-side cost of committing to a second root in the
  derivation proof.

## Targets

Proposed, to be confirmed before measuring:

| | Desktop browser | Phone browser |
|---|---|---|
| List ready after page load, 1.3 million entries | 5 s or less | 15 s or less |
| Proof, threads on | 10 s or less | 30 s or less |
| Proof, single thread | 30 s or less | 60 s or less |
| Peak memory | under 2 GB | under 1 GB |
| Whole flow inside the 10 minute request | always | always |

The phone proof time comes from Phase 17 of `EXECUTION_PLAN.md`. The rest
are placeholders. "List ready" is new: the design makes the customer wait
on it before they can sign.

## Decision at the end

| Result | Decision |
|---|---|
| Targets met with threads and without | Build the browser prover on the SHA-256 tree. Poseidon2 stays optional |
| Met with threads, missed without | Run step 7. If Poseidon2 fixes the fallback and the operator cost is acceptable, adopt it; otherwise ship threads-only and send other browsers to the desktop program |
| Missed on phones in both modes | Browser prover for desktop only. Phones wait for a native app |
| Missed everywhere | Keep the installed desktop program as the only prover |
| No return path survives step 5 | Ship download-and-upload, and treat the one-button send as a later change to the request schema |

## Risks

| Risk | Why it matters | Handling |
|---|---|---|
| In-app wallet browsers do not allow threads | That is where many customers will open the link | Measured explicitly in step 6; the fallback must stand on its own |
| Isolation headers break a launch wallet, or the way back to the bank | The customer cannot sign, or cannot deliver the proof | Steps 4 and 5 test both before the flow is treated as final |
| Phone browsers kill the tab on memory | A proof that never finishes | Record peak memory and failure mode; this is the main case for Poseidon2 |
| The list download is slow on a real connection | The customer waits on screen 3 before they can sign | Start it on screen 1; measure on a throttled connection, not only localhost |
| The page reads the root through an endpoint someone could tamper with | A false "matches the published list" defeats the check that protects the wallet | Decide whose endpoint it is; consider reading from two and requiring agreement |
| The page is served by the relying party | The bank's code could read the address, and the privacy claim is empty | Separate package and origin from day one. Who publishes it is still open |
| Browser proofs differ subtly from native | A proof the verifier rejects | Every browser proof goes through the existing verifier in step 1's check |

## Decisions needed from the product side

- Who publishes and hosts the prover page.
- Whose RPC endpoint the page uses to read the published root before a
  wallet is connected.
- How the proof returns to the bank, and whether a return address is added
  to the signed request.
- Which wallets are supported at launch.
- Whether to distribute by content hash (IPFS). Public gateways do not
  send the isolation headers, so this depends on the single-thread result.
- The wording about one wallet serving several accounts, which follows
  from Mode A having no uniqueness.

## Estimate

About 10 working days without the Poseidon2 comparison, about 12 with it,
for one implementer. That is 4 more than the first version of this plan:
3 for building the designed flow instead of a bare test page, and 1 for
the return path. The phone measurements need the physical devices.
