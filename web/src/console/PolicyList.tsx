import { Link } from "react-router-dom";
import {
  backingPhrase,
  blocksAgo,
  blocksWithDuration,
  groupDigits,
  policyStatus,
  policyTitle,
  type PolicyStatus,
} from "./policyModel";
import { CONSOLE_ROOT, LockIcon, RegistryGate, useConsole } from "./shell";
import type { PolicyRecord } from "./registry";

export function StatusChips({ record, big = false }: { record: PolicyRecord; big?: boolean }) {
  const status: PolicyStatus = policyStatus(record.policy.active, record.listCount ?? 0);
  const label = { live: "Live", unpublished: "Not yet published", off: "Turned off" }[status];
  const size = big ? " big" : "";
  return (
    <>
      <span className={`pc-chip${size} ${status}`}>{label}</span>
      {record.frozen && (
        <span className={`pc-chip${size} locked`}>
          <LockIcon size={12} />
          <span>Locked</span>
        </span>
      )}
    </>
  );
}

function PolicyRow({ record, head }: { record: PolicyRecord; head: bigint }) {
  const { policy } = record;
  const latest = record.recentLists[0];
  const schedule = `${policy.active ? "Checked" : "Was checked"} every ${blocksWithDuration(
    policy.epochLengthBlocks,
    policy.chainId
  )}. Lists ${backingPhrase(policy.trustedMode)}.`;
  return (
    <li>
      <Link to={`${CONSOLE_ROOT}/${record.id}`} className="pc-list-item">
        <div className="pc-list-main">
          <div className="pc-title-row" style={{ gap: "8px 10px" }}>
            <span className="pc-list-name">{policyTitle(policy, record.token)}</span>
            <StatusChips record={record} />
            {policy.version > 1 && <span className="pc-list-sub">Version {policy.version}</span>}
          </div>
          <span className="pc-list-sub">{schedule}</span>
        </div>
        <div className="pc-stat">
          <span className="pc-stat-label">Wallets on the list</span>
          <span className="pc-stat-value">
            {record.listCount === null ? "Not available" : latest ? groupDigits(latest.entry.memberCount) : "None yet"}
          </span>
        </div>
        <div className="pc-stat">
          <span className="pc-stat-label">{latest ? "Last published" : "Settings"}</span>
          <span className="pc-stat-value">
            {latest
              ? blocksAgo(head - latest.entry.publishedAt, policy.chainId)
              : record.frozen
                ? "Locked"
                : "Still editable"}
          </span>
        </div>
      </Link>
    </li>
  );
}

export default function PolicyList() {
  const { who } = useConsole();
  return (
    <RegistryGate>
      {(data) => (
        <main className="pc-main" style={{ paddingTop: 40, gap: 28 }}>
          <div className="pc-head-row">
            <div className="pc-head" style={{ flex: "1 1 420px", minWidth: 0 }}>
              <h1>Policies</h1>
              <p className="pc-lede" style={{ maxWidth: "60ch" }}>
                A policy is one rule, such as "holds at least 10 ETH". The publisher checks it on a schedule and
                publishes the list of wallets that pass. Banks ask customers to prove they are on that list.
              </p>
            </div>
            <Link to={`${CONSOLE_ROOT}/new`} className="pc-btn primary">
              <svg aria-hidden="true" width="18" height="18" viewBox="0 0 18 18" fill="none" stroke="#fff" strokeWidth="2" strokeLinecap="round">
                <path d="M9 3.5v11" />
                <path d="M3.5 9h11" />
              </svg>
              <span>New policy</span>
            </Link>
          </div>

          {who.isConnected && !who.isOwner && (
            <div className="pc-banner warn" role="status">
              <span>You are viewing as a wallet that is not the registry owner, so you cannot make changes.</span>
            </div>
          )}

          {data.policies.length === 0 ? (
            <div className="pc-empty">
              <span className="pc-list-name">No policies yet</span>
              <p className="pc-note">The registry has no policies this console can find.</p>
              <Link to={`${CONSOLE_ROOT}/new`} className="pc-btn outline">
                Create the first policy
              </Link>
            </div>
          ) : (
            <ul className="pc-list">
              {data.policies.map((record) => (
                <PolicyRow key={record.id} record={record} head={data.blockNumber} />
              ))}
            </ul>
          )}

          {data.discoveryNote && <p className="pc-note">{data.discoveryNote}</p>}
          <p className="pc-note">
            A policy's rule locks the first time a list is published under it, so a published list can never change
            meaning. To change a locked rule, create a new version.
          </p>
        </main>
      )}
    </RegistryGate>
  );
}
