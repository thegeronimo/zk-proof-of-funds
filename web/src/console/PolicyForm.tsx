/**
 * Create a policy, edit one that is not yet locked, or start a new version of
 * a locked one. One form, then a review step; nothing is sent until the owner
 * confirms in their wallet on the review step.
 */

import { useEffect, useId, useMemo, useState, type ReactNode } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { formatEther } from "viem";
import { ORACLE_ADDRESS, POLICY_REGISTRY_ADDRESS } from "../config/contracts";
import {
  ZERO_ADDRESS,
  assetDisplay,
  blocksAsDuration,
  blocksWithDuration,
  chainName,
  draftFromPolicy,
  emptyDraft,
  formatAmount,
  groupDigits,
  isAddress,
  parseAmount,
  parseDraft,
  parseWhole,
  plainWords,
  publisherSettings,
  randomPolicyId,
  type DraftErrors,
  type DraftField,
  type ParsedDraft,
  type PolicyDraft,
  type TokenInfo,
} from "./policyModel";
import {
  CONSOLE_ROOT,
  LockIcon,
  NotOwnerCard,
  RegistryGate,
  WrongChainBanner,
  useConsole,
} from "./shell";
import {
  REGISTRY_CHAIN_ID,
  useFeeEstimate,
  useRegistryHead,
  useRegistryWrite,
  useTokenInfo,
  type PolicyRecord,
  type RegistryOverview,
  type RegistryWrite,
} from "./registry";

const NETWORKS = [1, 11155111, 31337];
const LOCK_LABEL = "Locks at first publication";

function Field({
  label,
  locks = true,
  hint,
  error,
  children,
}: {
  label: string;
  locks?: boolean;
  hint?: ReactNode;
  error?: string;
  children: (props: { id: string; "aria-invalid": boolean; "aria-describedby": string }) => ReactNode;
}) {
  const id = useId();
  return (
    <div className="pc-field">
      <label htmlFor={id} className="pc-label">
        <span>{label}</span>
        {locks && <LockIcon label={LOCK_LABEL} />}
      </label>
      {children({ id, "aria-invalid": Boolean(error), "aria-describedby": `${id}-help` })}
      <p id={`${id}-help`} className={error ? "pc-error" : "pc-hint"} role={error ? "alert" : undefined}>
        {error ?? hint}
      </p>
    </div>
  );
}

function Choice({
  name,
  checked,
  onChange,
  title,
  children,
}: {
  name: string;
  checked: boolean;
  onChange: () => void;
  title: string;
  children: ReactNode;
}) {
  return (
    <label className={`pc-choice${checked ? " on" : ""}`}>
      <input type="radio" name={name} checked={checked} onChange={onChange} />
      <span className="pc-choice-text">
        <span className="pc-choice-title">{title}</span>
        <span className="pc-choice-desc">{children}</span>
      </span>
    </label>
  );
}

function download(filename: string, data: unknown) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2) + "\n"], { type: "application/json" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  URL.revokeObjectURL(url);
}

export function DownloadSettings({
  policyId,
  parsed,
  token,
}: {
  policyId: string;
  parsed: ParsedDraft["policy"];
  token: TokenInfo | null;
}) {
  return (
    <button
      type="button"
      className="pc-btn outline"
      onClick={() =>
        download(
          `policy-${policyId.slice(2, 10)}.json`,
          publisherSettings(policyId, parsed, token, {
            registryChainId: REGISTRY_CHAIN_ID,
            registry: POLICY_REGISTRY_ADDRESS,
            oracle: ORACLE_ADDRESS,
          })
        )
      }
    >
      Download publisher settings
    </button>
  );
}

type Mode = "create" | "edit";

function Editor({
  mode,
  data,
  existing,
  versionOf,
}: {
  mode: Mode;
  data: RegistryOverview;
  /** The policy being edited (edit mode). */
  existing: PolicyRecord | null;
  /** The policy a new version is being started from (create mode). */
  versionOf: PolicyRecord | null;
}) {
  const { who } = useConsole();
  const navigate = useNavigate();
  const head = useRegistryHead();
  const write = useRegistryWrite();

  const [draft, setDraft] = useState<PolicyDraft>(() => {
    if (existing) return draftFromPolicy(existing.id, existing.policy, existing.token);
    if (versionOf) {
      return {
        ...draftFromPolicy(randomPolicyId(), versionOf.policy, versionOf.token),
        startBlock: "",
        version: versionOf.policy.version + 1,
      };
    }
    return emptyDraft(REGISTRY_CHAIN_ID, who.address ?? "");
  });
  const [step, setStep] = useState<"edit" | "review">("edit");
  const [showErrors, setShowErrors] = useState(false);

  const set = <K extends keyof PolicyDraft>(key: K, value: PolicyDraft[K]) =>
    setDraft((current) => ({ ...current, [key]: value }));

  const tokenQuery = useTokenInfo(draft.chainId, draft.asset === "token" ? draft.tokenAddress.trim() : "");
  // While the token contract is being read (or if it stops answering), an
  // edit keeps the decimals its amount was prefilled with. Without this a
  // whole-unit amount would be reparsed as base units.
  const source = existing ?? versionOf;
  const seeded =
    source?.token && source.policy.tokenAddress.toLowerCase() === draft.tokenAddress.trim().toLowerCase()
      ? source.token
      : null;
  const token = draft.asset === "token" ? (tokenQuery.data ?? seeded) : null;
  const tokenAddressValid = draft.asset === "token" && isAddress(draft.tokenAddress.trim());
  const tokenUnreadable = tokenAddressValid && tokenQuery.isFetched && token === null;
  const asset = assetDisplay(draft.asset === "eth" ? ZERO_ADDRESS : draft.tokenAddress.trim(), token);

  const currentBlock = head.data ?? data.blockNumber;
  const result = useMemo(
    () => parseDraft(draft, token, currentBlock, existing ? existing.policy.active : true),
    [draft, token, currentBlock, existing]
  );
  const parsed = "ok" in result ? result.ok : null;
  const errors: DraftErrors = showErrors && "errors" in result ? result.errors : {};
  const err = (field: DraftField) => errors[field];

  const request: RegistryWrite | null = parsed
    ? { functionName: mode === "create" ? "createPolicy" : "updatePolicy", args: [parsed.policyId, parsed.policy] }
    : null;
  const fee = useFeeEstimate(step === "review" ? request : null, who.address);

  // A step change should start at the top, as a page change would.
  useEffect(() => {
    window.scrollTo(0, 0);
  }, [step]);

  const everyHint = (() => {
    const blocks = parseWhole(draft.everyBlocks);
    const duration = blocks ? blocksAsDuration(blocks, draft.chainId) : null;
    return `${duration ? `${duration[0].toUpperCase()}${duration.slice(1)}. ` : ""}Each check produces one list.`;
  })();
  const validHint = (() => {
    const blocks = parseWhole(draft.validBlocks);
    const duration = blocks ? blocksAsDuration(blocks, draft.chainId) : null;
    return `${duration ? `${duration[0].toUpperCase()}${duration.slice(1)}. ` : ""}After that, banks treat it as stale.`;
  })();
  const ageHint = (() => {
    const blocks = parseWhole(draft.maxBlockAge);
    const duration = blocks ? blocksAsDuration(blocks, draft.chainId) : null;
    return `How long after a check window closes a proven list can still be published${
      duration ? `: ${duration}` : ""
    }. 256 blocks is the most allowed.`;
  })();
  const minimumHint = (() => {
    if (draft.asset === "eth") return "In whole ETH. Decimals are allowed, for example 0.5.";
    if (!asset.known) return "In the token's smallest units, because its decimals could not be read.";
    const amount = parseAmount(draft.minimum, asset.decimals);
    const stored = "value" in amount && amount.value > 0n ? `, so this is stored as ${groupDigits(amount.value)} base units` : "";
    return `In whole tokens. ${asset.unit} uses ${asset.decimals} decimals${stored}.`;
  })();

  const summary = parsed
    ? plainWords(parsed.policy, token)
    : "Fill in the rule and it is spelled out here in one sentence.";

  const heading = mode === "edit" ? "Edit policy" : versionOf ? "New version" : "New policy";
  const backTo = existing ? `${CONSOLE_ROOT}/${existing.id}` : versionOf ? `${CONSOLE_ROOT}/${versionOf.id}` : CONSOLE_ROOT;

  async function submit() {
    if (!request || !parsed) return;
    // "The current block" is settled now, when the owner confirms.
    const fresh = parsed.startAtCurrentBlock && head.data ? { ...parsed.policy, startBlock: head.data } : parsed.policy;
    const ok = await write.send({ ...request, args: [parsed.policyId, fresh] } as RegistryWrite);
    if (ok) navigate(`${CONSOLE_ROOT}/${parsed.policyId}`);
  }

  if (step === "review" && parsed) {
    const p = parsed.policy;
    const isToken = p.tokenAddress !== ZERO_ADDRESS;
    const amount = formatAmount(p.thresholdWei, asset.decimals);
    const rows: [string, ReactNode][] = [
      ["Asset", isToken ? `${asset.known ? `${asset.unit}, token` : "Token"} contract ${p.tokenAddress}` : "ETH"],
      [
        "Minimum balance",
        asset.known
          ? `${amount} ${asset.unit}. Stored as ${groupDigits(p.thresholdWei)} base units, at ${asset.decimals} decimals`
          : `${groupDigits(p.thresholdWei)} base units. The token's decimals could not be read`,
      ],
      ["Network", chainName(p.chainId)],
      ["Checked every", blocksWithDuration(p.epochLengthBlocks, p.chainId)],
      ["A list stays valid for", blocksWithDuration(p.rootTTLBlocks, p.chainId)],
      [
        "First check",
        parsed.startAtCurrentBlock
          ? `The current block when you confirm, about block ${groupDigits(p.startBlock)}`
          : `Block ${groupDigits(p.startBlock)}`,
      ],
      ["Each list is meant to be backed by", p.trustedMode ? "The publisher's signature" : "A zero-knowledge proof"],
      ["Publisher", p.operator],
      ["Advanced", `Label: ${p.scope || "(empty)"}. Publishing deadline: ${groupDigits(p.maxBlockAge)} blocks after a check closes`],
      ["Version", String(p.version)],
      ["Policy ID", parsed.policyId],
    ];
    const next: [string, string][] = [
      [
        "Your wallet asks you to confirm one transaction",
        `It goes to the policy registry on ${chainName(REGISTRY_CHAIN_ID)}. You pay the network fee.`,
      ],
      mode === "create"
        ? ["The policy appears as Not yet published", "You can still edit any setting until the first list goes out."]
        : ["The policy keeps its ID", "Its settings change as soon as the transaction is confirmed."],
      ...(isToken
        ? [
            [
              "The publisher records how the token stores balances",
              "A one-time setting on the list contract, made from the publisher address before the first list. The settings file explains it.",
            ] as [string, string],
          ]
        : []),
      [
        "The publisher's first list locks the rule",
        "From then on only the publisher address can change. The policy can be turned off, but a locked policy cannot be turned back on.",
      ],
    ];
    return (
      <main className="pc-main">
        <div className="pc-head">
          <button type="button" className="pc-btn plain pc-back" style={{ padding: 0 }} onClick={() => setStep("edit")}>
            Back to edit
          </button>
          <h1>{mode === "create" ? "Review and create" : "Review and save"}</h1>
          <p className="pc-lede">
            Check the rule reads the way you mean it. Nothing is {mode === "create" ? "created" : "changed"} until
            you confirm in your wallet.
          </p>
        </div>
        <WrongChainBanner />
        <div className="pc-cols">
          <div className="pc-col-main">
            <section className="pc-card">
              <p className="pc-sentence">{plainWords(p, token).split(", checked")[0]}</p>
              <dl className="pc-dl">
                {rows.map(([term, value]) => (
                  <div key={term}>
                    <dt>{term}</dt>
                    <dd>{value}</dd>
                  </div>
                ))}
              </dl>
            </section>
            <section className="pc-card">
              <h2>For the publisher</h2>
              <p className="pc-lede" style={{ fontSize: 15, maxWidth: "60ch" }}>
                The publisher's software reads the rule from the registry, so it needs the policy ID and where the
                contracts are. Download the file and hand it to whoever runs the publisher.
              </p>
              <div>
                <DownloadSettings policyId={parsed.policyId} parsed={p} token={token} />
              </div>
            </section>
            {write.state.phase === "failed" && (
              <div className="pc-banner bad" role="alert">
                <span>{write.state.message}</span>
              </div>
            )}
            <div className="pc-actions" style={{ gap: "12px 20px" }}>
              <button
                type="button"
                className="pc-btn primary"
                style={{ padding: "0 28px" }}
                disabled={write.busy || who.wrongChain}
                onClick={submit}
              >
                {write.state.phase === "checking"
                  ? "Checking…"
                  : write.state.phase === "wallet"
                    ? "Confirm in your wallet…"
                    : write.state.phase === "confirming"
                      ? "Waiting for the network…"
                      : mode === "create"
                        ? "Create policy"
                        : "Save changes"}
              </button>
              <p className="pc-note" style={{ flex: "1 1 260px" }} role="status">
                Opens your wallet to confirm.{" "}
                {fee.data
                  ? `Estimated network fee: about ${Number(formatEther(fee.data)).toPrecision(2)} ETH.`
                  : fee.isFetching
                    ? "Estimating the network fee…"
                    : "The network fee could not be estimated; your wallet will show it."}
              </p>
            </div>
          </div>
          <aside className="pc-col-side">
            <section className="pc-card tight" style={{ gap: 18 }}>
              <h2>What happens next</h2>
              <ol className="pc-steps">
                {next.map(([title, text], i) => (
                  <li key={title}>
                    <span className="pc-step-n">{i + 1}</span>
                    <span className="pc-step-t">
                      <strong>{title}</strong>
                      <span>{text}</span>
                    </span>
                  </li>
                ))}
              </ol>
            </section>
          </aside>
        </div>
      </main>
    );
  }

  return (
    <main className="pc-main">
      <div className="pc-head">
        <Link to={backTo} className="pc-back">
          {backTo === CONSOLE_ROOT ? "Back to policies" : "Back to the policy"}
        </Link>
        <h1>{heading}</h1>
        <p className="pc-lede">
          {versionOf
            ? "A new version is a separate policy with its own ID. The version you started from keeps running until you turn it off."
            : "Describe the rule a wallet has to meet. Settings marked with a lock become permanent the first time a list is published."}
        </p>
      </div>
      <WrongChainBanner />
      <div className="pc-cols">
        <form
          className="pc-col-main"
          noValidate
          onSubmit={(event) => {
            event.preventDefault();
            if (parsed) setStep("review");
            else setShowErrors(true);
          }}
        >
          <section className="pc-card">
            <h2>1. The rule</h2>
            <fieldset className="pc-fieldset">
              <legend className="pc-label">
                <span>Asset</span>
                <LockIcon label={LOCK_LABEL} />
              </legend>
              <div className="pc-choices">
                <Choice name="asset" checked={draft.asset === "eth"} onChange={() => set("asset", "eth")} title="ETH">
                  The network's own currency.
                </Choice>
                <Choice name="asset" checked={draft.asset === "token"} onChange={() => set("asset", "token")} title="A token">
                  Any ERC-20 token, named by its contract address.
                </Choice>
              </div>
            </fieldset>
            {draft.asset === "token" && (
              <Field
                label="Token contract"
                error={err("tokenAddress")}
                hint={
                  !tokenAddressValid
                    ? "The token's contract address on the network chosen below."
                    : tokenQuery.isFetching
                      ? "Reading the token contract…"
                      : token
                        ? `Recognised as ${token.symbol}, ${token.decimals} decimals, read from the token contract. Amounts below are in whole ${token.symbol}.`
                        : `No token answered at this address on ${chainName(draft.chainId)}. Check the address and network. If you continue, enter the minimum in the token's smallest units.`
                }
              >
                {(props) => (
                  <input
                    {...props}
                    className="pc-input mono"
                    type="text"
                    spellCheck={false}
                    autoComplete="off"
                    placeholder="0x…"
                    value={draft.tokenAddress}
                    onChange={(e) => set("tokenAddress", e.target.value)}
                  />
                )}
              </Field>
            )}
            {tokenUnreadable && (
              <div className="pc-banner warn" role="status">
                <span>This address did not answer as a token. A policy on the wrong address will never list anyone.</span>
              </div>
            )}
            <div className="pc-row">
              <Field label="Minimum balance" error={err("minimum")} hint={minimumHint}>
                {(props) => (
                  <div className="pc-input-row">
                    <input
                      {...props}
                      className="pc-input"
                      type="text"
                      inputMode="decimal"
                      autoComplete="off"
                      value={draft.minimum}
                      onChange={(e) => set("minimum", e.target.value)}
                    />
                    <span className="pc-unit">{asset.unit}</span>
                  </div>
                )}
              </Field>
              <Field label="Network" hint="Balances on other networks are not counted.">
                {(props) => (
                  <select
                    {...props}
                    className="pc-input"
                    value={draft.chainId}
                    onChange={(e) => set("chainId", Number(e.target.value))}
                  >
                    {[...new Set([...NETWORKS, draft.chainId])].map((id) => (
                      <option key={id} value={id}>
                        {chainName(id)}
                      </option>
                    ))}
                  </select>
                )}
              </Field>
            </div>
          </section>

          <section className="pc-card">
            <h2>2. The schedule</h2>
            <div className="pc-row">
              <Field label="Check every" error={err("everyBlocks")} hint={everyHint}>
                {(props) => (
                  <div className="pc-input-row">
                    <input {...props} className="pc-input" type="text" inputMode="numeric" value={draft.everyBlocks} onChange={(e) => set("everyBlocks", e.target.value)} />
                    <span className="pc-unit">blocks</span>
                  </div>
                )}
              </Field>
              <Field label="A list stays valid for" error={err("validBlocks")} hint={validHint}>
                {(props) => (
                  <div className="pc-input-row">
                    <input {...props} className="pc-input" type="text" inputMode="numeric" value={draft.validBlocks} onChange={(e) => set("validBlocks", e.target.value)} />
                    <span className="pc-unit">blocks</span>
                  </div>
                )}
              </Field>
            </div>
            <Field
              label="First check"
              error={err("startBlock")}
              hint={`Checks are counted from this block. Leave empty to start at the current block when you confirm (now about ${groupDigits(currentBlock)}).`}
            >
              {(props) => (
                <input
                  {...props}
                  className="pc-input"
                  type="text"
                  inputMode="numeric"
                  placeholder="The current block when you confirm"
                  value={draft.startBlock}
                  onChange={(e) => set("startBlock", e.target.value)}
                />
              )}
            </Field>
          </section>

          <section className="pc-card">
            <h2>3. The publisher</h2>
            <Field
              label="Publisher address"
              locks={false}
              error={err("publisher")}
              hint="The only address allowed to publish lists for this policy. You can change it later."
            >
              {(props) => (
                <input
                  {...props}
                  className="pc-input mono"
                  type="text"
                  spellCheck={false}
                  autoComplete="off"
                  placeholder="0x…"
                  value={draft.publisher}
                  onChange={(e) => set("publisher", e.target.value)}
                />
              )}
            </Field>
          </section>

          <section className="pc-card">
            <h2>4. How each list is backed</h2>
            <fieldset className="pc-fieldset" style={{ gap: 12 }}>
              <legend className="pc-label">
                <span>Evidence the publisher is expected to give</span>
                <LockIcon label={LOCK_LABEL} />
              </legend>
              <div className="pc-choices">
                <Choice name="backing" checked={draft.backing === "proof"} onChange={() => set("backing", "proof")} title="Zero-knowledge proof">
                  Each list should come with a proof that every wallet on it held the minimum. Slower and costlier to
                  publish.
                </Choice>
                <Choice name="backing" checked={draft.backing === "signature"} onChange={() => set("backing", "signature")} title="Publisher's signature">
                  The publisher vouches for each list. Faster and cheaper. Banks are trusting the publisher.
                </Choice>
              </div>
            </fieldset>
            <p className="pc-hint">
              This records what the policy expects. The list contract does not refuse an unproven list from the
              publisher, so every list carries its own label saying how it was actually backed, and banks should
              check that label.
            </p>
            <p className="pc-hint">
              Either way, a list shows who passed. It does not prove that no qualifying wallet was left off.
            </p>
          </section>

          <details className="pc-details">
            <summary>Advanced settings</summary>
            <div className="pc-details-body">
              <div className="pc-row">
                <Field
                  label="Label"
                  hint="A free-text label stored with the rule and counted in its fingerprint. It does not change who qualifies. Most policies use the default."
                >
                  {(props) => (
                    <input {...props} className="pc-input" type="text" value={draft.scope} onChange={(e) => set("scope", e.target.value)} />
                  )}
                </Field>
                <Field label="Publishing deadline" error={err("maxBlockAge")} hint={ageHint}>
                  {(props) => (
                    <div className="pc-input-row">
                      <input {...props} className="pc-input" type="text" inputMode="numeric" value={draft.maxBlockAge} onChange={(e) => set("maxBlockAge", e.target.value)} />
                      <span className="pc-unit">blocks</span>
                    </div>
                  )}
                </Field>
              </div>
              <Field
                label="Policy ID"
                locks={false}
                error={err("policyId")}
                hint={
                  mode === "edit"
                    ? "A policy keeps its ID for life."
                    : "Generated at random. Banks name the policy by this ID. Change it only if you need a specific one."
                }
              >
                {(props) => (
                  <input
                    {...props}
                    className="pc-input mono"
                    type="text"
                    spellCheck={false}
                    disabled={mode === "edit"}
                    value={draft.policyId}
                    onChange={(e) => set("policyId", e.target.value)}
                  />
                )}
              </Field>
            </div>
          </details>

          {showErrors && !parsed && (
            <div className="pc-banner bad" role="alert">
              <span>Some settings need fixing before you can review. They are marked above.</span>
            </div>
          )}
          <div className="pc-actions">
            <button type="submit" className="pc-btn primary" style={{ padding: "0 28px" }}>
              Review
            </button>
            <Link to={backTo} className="pc-btn plain">
              Cancel
            </Link>
          </div>
        </form>

        <aside className="pc-side">
          <div className="pc-side-dark">
            <h2>In plain words</h2>
            <p aria-live="polite">{summary}</p>
          </div>
          <div className="pc-side-part" style={{ borderTop: 0 }}>
            <h2>Locks at first publication</h2>
            <ul>
              <li>Asset, minimum balance and network</li>
              <li>The schedule</li>
              <li>How each list is backed</li>
              <li>The label and the publishing deadline</li>
            </ul>
          </div>
          <div className="pc-side-part">
            <h2>Can change after that</h2>
            <ul>
              <li>The publisher address</li>
              <li>Turning the policy off, which is then permanent</li>
            </ul>
          </div>
          <div className="pc-side-foot">
            Until the first list is published you can still edit everything. After that, a different rule needs a
            new version, and banks using this one are not affected.
          </div>
        </aside>
      </div>
    </main>
  );
}

export default function PolicyForm({ mode }: { mode: Mode }) {
  const { who } = useConsole();
  const { policyId } = useParams();
  const [search] = useSearchParams();
  const from = search.get("from");

  return (
    <RegistryGate>
      {(data) => {
        if (!who.isOwner) return <NotOwnerCard />;
        const find = (id: string | null | undefined) =>
          id ? (data.policies.find((p) => p.id.toLowerCase() === id.toLowerCase()) ?? null) : null;
        const existing = mode === "edit" ? find(policyId) : null;
        const versionOf = mode === "create" ? find(from) : null;

        if (mode === "edit" && (!existing || existing.frozen)) {
          return (
            <main className="pc-main narrow">
              <section className="pc-card">
                <h1 style={{ fontSize: 30 }}>{existing ? "This policy is locked" : "Policy not found"}</h1>
                <p className="pc-lede">
                  {existing
                    ? "Its rule can no longer be edited. To use different settings, create a new version."
                    : "The registry has no policy with this ID."}
                </p>
                <div className="pc-actions">
                  {existing && (
                    <Link to={`${CONSOLE_ROOT}/new?from=${existing.id}`} className="pc-btn primary">
                      New version
                    </Link>
                  )}
                  <Link to={existing ? `${CONSOLE_ROOT}/${existing.id}` : CONSOLE_ROOT} className="pc-btn outline">
                    {existing ? "Back to the policy" : "View policies"}
                  </Link>
                </div>
              </section>
            </main>
          );
        }
        // Keyed so that switching between policies starts from a clean form.
        return <Editor key={`${mode}:${policyId ?? from ?? "new"}`} mode={mode} data={data} existing={existing} versionOf={versionOf} />;
      }}
    </RegistryGate>
  );
}
