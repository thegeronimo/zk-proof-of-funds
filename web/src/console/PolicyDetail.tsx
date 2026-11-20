/**
 * One policy: what it says, the lists published under it, the IDs a bank
 * needs, and the few things the owner can still change.
 */

import { useEffect, useState, type ReactNode } from "react";
import { Link, useParams } from "react-router-dom";
import { getAddress } from "viem";
import { PROVENANCE_LABEL, type Provenance } from "../config/contracts";
import {
  ZERO_ADDRESS,
  addressProblem,
  blocksAgo,
  blocksAsDuration,
  blocksWithDuration,
  chainName,
  formatThresholdOf,
  groupDigits,
  isAddress,
  plainWords,
  policyTitle,
  shortAddress,
} from "./policyModel";
import { CONSOLE_ROOT, RegistryGate, WrongChainBanner, useConsole } from "./shell";
import { DownloadSettings } from "./PolicyForm";
import { StatusChips } from "./PolicyList";
import { rememberPolicyId, useRegistryWrite, type PolicyRecord, type RegistryWrite } from "./registry";

function CopyRow({ label, value, help }: { label: string; value: string; help: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
      <span style={{ fontSize: 14, fontWeight: 600 }}>{label}</span>
      <div className="pc-code-row">
        <code className="pc-code">{value}</code>
        <button
          type="button"
          className="pc-btn small outline"
          onClick={async () => {
            await navigator.clipboard.writeText(value);
            setCopied(true);
            setTimeout(() => setCopied(false), 2000);
          }}
        >
          <span aria-live="polite">{copied ? "Copied" : "Copy"}</span>
        </button>
      </div>
      <p className="pc-hint">{help}</p>
    </div>
  );
}

/** A manage row that opens an inline confirmation before anything is sent. */
function ManageRow({
  title,
  text,
  action,
  danger = false,
  disabledReason,
  children,
}: {
  title: string;
  text: string;
  action: string;
  danger?: boolean;
  disabledReason?: string | null;
  children: (close: () => void) => ReactNode;
}) {
  const [open, setOpen] = useState(false);
  return (
    <div className="pc-manage-row">
      <div className="pc-manage-text">
        <strong>{title}</strong>
        <span>{text}</span>
        {disabledReason && <span>{disabledReason}</span>}
      </div>
      {!open && (
        <button
          type="button"
          className={`pc-btn small ${danger ? "danger" : "outline"}`}
          disabled={Boolean(disabledReason)}
          onClick={() => setOpen(true)}
        >
          {action}
        </button>
      )}
      {open && <div className="pc-confirm">{children(() => setOpen(false))}</div>}
    </div>
  );
}

function Manage({ record }: { record: PolicyRecord }) {
  const { who } = useConsole();
  const write = useRegistryWrite();
  const [publisher, setPublisher] = useState("");
  const { policy, frozen, id } = record;

  const notOwner = who.isOwner ? null : "Only the registry owner can do this.";
  const blocked = notOwner ?? (who.wrongChain ? "Switch your wallet to the registry's network first." : null);

  async function run(request: RegistryWrite, close: () => void) {
    if (await write.send(request)) close();
  }

  const status =
    write.state.phase === "failed" ? (
      <p className="pc-error" role="alert">
        {write.state.message}
      </p>
    ) : write.busy ? (
      <p className="pc-hint" role="status">
        {write.state.phase === "wallet" ? "Confirm in your wallet…" : "Waiting for the network…"}
      </p>
    ) : null;

  const newPublisher = publisher.trim();
  const publisherOk =
    isAddress(newPublisher) &&
    newPublisher.toLowerCase() !== ZERO_ADDRESS &&
    newPublisher.toLowerCase() !== policy.operator.toLowerCase();

  return (
    <section className="pc-card" style={{ gap: 0 }}>
      <h2 style={{ marginBottom: 20 }}>Manage</h2>
      <div className="pc-manage">
        {!frozen && (
          <div className="pc-manage-row">
            <div className="pc-manage-text">
              <strong>Edit settings</strong>
              <span>No list has been published yet, so every setting can still change.</span>
              {notOwner && <span>{notOwner}</span>}
            </div>
            {who.isOwner && (
              <Link to={`${CONSOLE_ROOT}/${id}/edit`} className="pc-btn small outline">
                Edit
              </Link>
            )}
          </div>
        )}

        <ManageRow
          title="Change the publisher"
          text="Move publishing to a different address. The rule and past lists are not affected."
          action="Change publisher"
          disabledReason={blocked}
        >
          {(close) => (
            <>
              <label className="pc-label" htmlFor="pc-new-publisher">
                New publisher address
              </label>
              <input
                id="pc-new-publisher"
                className="pc-input mono"
                type="text"
                spellCheck={false}
                autoComplete="off"
                placeholder="0x…"
                value={publisher}
                onChange={(e) => setPublisher(e.target.value)}
              />
              {addressProblem(publisher) && publisher.trim().length >= 42 && (
                <p className="pc-error" role="alert">
                  {addressProblem(publisher)}
                </p>
              )}
              <p className="pc-hint">
                Currently {policy.operator}. The old address stops being able to publish as soon as this is confirmed.
              </p>
              {status}
              <div className="pc-actions">
                <button
                  type="button"
                  className="pc-btn small primary"
                  disabled={!publisherOk || write.busy}
                  onClick={() =>
                    run(
                      { functionName: "updatePolicy", args: [id, { ...policy, operator: getAddress(newPublisher) }] },
                      () => {
                        setPublisher("");
                        close();
                      }
                    )
                  }
                >
                  Confirm in wallet
                </button>
                <button type="button" className="pc-btn small plain" disabled={write.busy} onClick={() => { write.reset(); close(); }}>
                  Cancel
                </button>
              </div>
            </>
          )}
        </ManageRow>

        <div className="pc-manage-row">
          <div className="pc-manage-text">
            <strong>Create a new version</strong>
            <span>
              Start a separate policy from these settings, with its own ID.
              {policy.active ? " This one keeps running until you turn it off." : ""}
            </span>
            {notOwner && <span>{notOwner}</span>}
          </div>
          {who.isOwner && (
            <Link to={`${CONSOLE_ROOT}/new?from=${id}`} className="pc-btn small outline">
              New version
            </Link>
          )}
        </div>

        {policy.active ? (
          <ManageRow
            title="Turn off"
            text="Stops new lists from being published. Lists already published are not withdrawn."
            action="Turn off policy"
            danger
            disabledReason={blocked}
          >
            {(close) => (
              <>
                <p style={{ fontSize: 15, fontWeight: 600 }}>
                  {frozen ? "Turn this policy off for good?" : "Turn this policy off?"}
                </p>
                <p className="pc-hint">
                  {frozen
                    ? "This policy is locked, and a locked policy cannot be turned back on. To publish under this rule again you would need a new version, with a new ID that banks have to adopt."
                    : "No list has been published yet, so you can turn it back on later."}
                </p>
                {status}
                <div className="pc-actions">
                  <button
                    type="button"
                    className="pc-btn small danger solid"
                    disabled={write.busy}
                    onClick={() => run({ functionName: "deactivatePolicy", args: [id] }, close)}
                  >
                    {frozen ? "Turn off permanently" : "Turn off"}
                  </button>
                  <button type="button" className="pc-btn small plain" disabled={write.busy} onClick={() => { write.reset(); close(); }}>
                    Cancel
                  </button>
                </div>
              </>
            )}
          </ManageRow>
        ) : frozen ? (
          <div className="pc-manage-row">
            <div className="pc-manage-text">
              <strong>Turned off</strong>
              <span>
                This policy is locked and off, which is permanent. Its published lists stay valid until they expire.
              </span>
            </div>
          </div>
        ) : (
          <ManageRow
            title="Turn back on"
            text="This policy is off. No list was ever published, so it can be turned on again."
            action="Turn on policy"
            disabledReason={blocked}
          >
            {(close) => (
              <>
                {status}
                <div className="pc-actions">
                  <button
                    type="button"
                    className="pc-btn small primary"
                    disabled={write.busy}
                    onClick={() => run({ functionName: "updatePolicy", args: [id, { ...policy, active: true }] }, close)}
                  >
                    Confirm in wallet
                  </button>
                  <button type="button" className="pc-btn small plain" disabled={write.busy} onClick={() => { write.reset(); close(); }}>
                    Cancel
                  </button>
                </div>
              </>
            )}
          </ManageRow>
        )}
      </div>
    </section>
  );
}

function Detail({ record, head }: { record: PolicyRecord; head: bigint }) {
  const { policy, token, recentLists, listCount } = record;
  const latest = recentLists[0];
  const isToken = policy.tokenAddress.toLowerCase() !== ZERO_ADDRESS;

  // The next list is for the check after the latest one. A proven list can
  // only be published once that check's window has closed; a list the
  // publisher merely asserts can be published while it is still open.
  const nextEpoch = latest ? latest.entry.epoch + 1n : 0n;
  const windowCloses = policy.startBlock + (nextEpoch + 1n) * policy.epochLengthBlocks;
  const blocksLeft = windowCloses - head;
  const nextDue = !policy.active
    ? "Not scheduled"
    : blocksLeft <= 0n
      ? "Closed, list due"
      : (() => {
          const duration = blocksAsDuration(blocksLeft, policy.chainId);
          return duration ? `In ${duration}` : `In ${groupDigits(blocksLeft)} blocks`;
        })();

  const rule: [string, ReactNode][] = [
    ["Asset", isToken ? `${token ? `${token.symbol}, ` : ""}${shortAddress(policy.tokenAddress)}` : "ETH"],
    ["Minimum balance", formatThresholdOf(policy, token)],
    ["Network", chainName(policy.chainId)],
    ["Checked every", `${groupDigits(policy.epochLengthBlocks)} blocks`],
    ["List valid for", `${groupDigits(policy.rootTTLBlocks)} blocks`],
    ["First check", `Block ${groupDigits(policy.startBlock)}`],
    ["Expected backing", policy.trustedMode ? "Publisher's signature" : "Zero-knowledge proof"],
    ["Label", policy.scope || "(empty)"],
    ["Publishing deadline", `${groupDigits(policy.maxBlockAge)} blocks after a check closes`],
    ["Publisher", <span title={policy.operator}>{shortAddress(policy.operator)}</span>],
  ];

  return (
    <main className="pc-main">
      <div className="pc-head">
        <Link to={CONSOLE_ROOT} className="pc-back">
          Back to policies
        </Link>
        <div className="pc-title-row">
          <h1>{policyTitle(policy, token)}</h1>
          <StatusChips record={record} big />
          <span className="pc-list-sub">Version {policy.version}</span>
        </div>
        <p className="pc-lede">{plainWords(policy, token)}</p>
      </div>
      <WrongChainBanner />
      {isToken && !token && (
        <div className="pc-banner warn" role="status">
          <span>
            The token contract did not answer on {chainName(policy.chainId)}, so amounts are shown in its smallest
            units.
          </span>
        </div>
      )}

      <div className="pc-tiles">
        <div className="pc-tile">
          <span className="pc-stat-label">Wallets on the latest list</span>
          <span className="pc-display">
            {listCount === null ? "Not available" : latest ? groupDigits(latest.entry.memberCount) : "None yet"}
          </span>
        </div>
        <div className="pc-tile">
          <span className="pc-stat-label">Last published</span>
          <span className="pc-display">
            {latest ? blocksAgo(head - latest.entry.publishedAt, policy.chainId) : "Never"}
          </span>
        </div>
        <div className="pc-tile">
          <span className="pc-stat-label">Next check window closes</span>
          <span className="pc-display">{nextDue}</span>
        </div>
      </div>

      <div className="pc-cols" style={{ gap: 24 }}>
        <div className="pc-col-main">
          <section className="pc-card">
            <h2>Recent lists</h2>
            {listCount === null ? (
              <p className="pc-note">
                This build has no list contract configured, so published lists cannot be shown.
              </p>
            ) : recentLists.length === 0 ? (
              <p className="pc-note">
                No list has been published yet. A proven list can be published once the first check window has
                closed.
              </p>
            ) : (
              <>
                <div className="pc-table-wrap">
                  <table className="pc-table">
                    <thead>
                      <tr>
                        <th scope="col">Check</th>
                        <th scope="col">Balances read at block</th>
                        <th scope="col">Wallets</th>
                        <th scope="col">Published</th>
                        <th scope="col">How it was backed</th>
                      </tr>
                    </thead>
                    <tbody>
                      {recentLists.map(({ index, entry }) => (
                        <tr key={index}>
                          <td>{groupDigits(entry.epoch)}</td>
                          <td>{groupDigits(entry.blockNumber)}</td>
                          <td className="strong">{groupDigits(entry.memberCount)}</td>
                          <td style={{ whiteSpace: "nowrap" }}>{blocksAgo(head - entry.publishedAt, policy.chainId)}</td>
                          <td>
                            {PROVENANCE_LABEL[Number(entry.provenance) as Provenance] ?? "Unknown"}
                            {entry.revoked ? ". Withdrawn by the owner" : head > entry.validUntil ? ". Expired" : ""}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                <p className="pc-note">
                  {listCount > recentLists.length && `Showing the latest ${recentLists.length} of ${groupDigits(listCount)}. `}
                  Each list is labelled with how it was actually backed. A list is valid for{" "}
                  {blocksWithDuration(policy.rootTTLBlocks, policy.chainId)} from the block its balances were read at.
                </p>
              </>
            )}
          </section>
          <Manage record={record} />
        </div>

        <div className="pc-col-side" style={{ flexBasis: 340 }}>
          <section className="pc-card tight">
            <h2>For banks that rely on this policy</h2>
            <CopyRow label="Policy ID" value={record.id} help="Names this policy in every proof request." />
            <CopyRow
              label="Rule fingerprint"
              value={record.fingerprint ?? record.configHash}
              help={
                record.frozen
                  ? "Changes if any locked setting changes. A bank that pins it is certain which rule a list was made under."
                  : "Not final yet: it changes with any edit, and with the publisher's one-time setup, until the first list is published."
              }
            />
          </section>
          <section className="pc-card tight" style={{ gap: 8 }}>
            <h2>The rule</h2>
            <dl className="pc-dl compact">
              {rule.map(([term, value]) => (
                <div key={term}>
                  <dt>{term}</dt>
                  <dd>{value}</dd>
                </div>
              ))}
            </dl>
          </section>
          <section className="pc-card tight">
            <h2>For the publisher</h2>
            <p className="pc-hint">The policy ID, the contract addresses and the setup steps, as one file.</p>
            <div>
              <DownloadSettings policyId={record.id} parsed={policy} token={token} />
            </div>
          </section>
        </div>
      </div>
    </main>
  );
}

export default function PolicyDetail() {
  const { policyId } = useParams();
  const { registry } = useConsole();
  const found = registry.data?.policies.some((p) => p.id.toLowerCase() === policyId?.toLowerCase());
  // A policy opened by link may be one the console cannot discover on its
  // own; remember the ID and look again.
  useEffect(() => {
    if (registry.data && !found && policyId && rememberPolicyId(policyId)) registry.refetch();
  }, [registry, found, policyId]);
  return (
    <RegistryGate>
      {(data) => {
        const record = data.policies.find((p) => p.id.toLowerCase() === policyId?.toLowerCase());
        if (!record) {
          return (
            <main className="pc-main narrow">
              <section className="pc-card">
                <h1 style={{ fontSize: 30 }}>Policy not found</h1>
                <p className="pc-lede">The registry has no policy with this ID that this console can find.</p>
                <div>
                  <Link to={CONSOLE_ROOT} className="pc-btn outline">
                    View policies
                  </Link>
                </div>
              </section>
            </main>
          );
        }
        return <Detail key={record.id} record={record} head={data.blockNumber} />;
      }}
    </RegistryGate>
  );
}
