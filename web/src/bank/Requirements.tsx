import { useState } from "react";
import { Link } from "react-router-dom";
import { useOverview, useRemoveRequirement, useRequirements } from "./api";
import {
  duration,
  evidenceShort,
  listLife,
  listProblemWords,
  plural,
  policyWords,
  type Overview,
  type Requirement,
} from "./bankModel";
import { groupDigits } from "../console/policyModel";
import { BANK_ROOT, ErrorCard, Loading, Mono } from "./shell";

function RequirementCard({ req, overview }: { req: Requirement; overview: Overview }) {
  const remove = useRemoveRequirement();
  const [confirming, setConfirming] = useState(false);
  const latest = req.list.latest;
  const words = policyWords(req.policyId);
  return (
    <li className="bk-req">
      <div className="bk-req-top">
        <div className="pc-list-main">
          <div className="pc-title-row" style={{ gap: "8px 10px" }}>
            <span className="pc-list-name">{req.label}</span>
            {req.list.problem ? (
              <span className="pc-chip bk-blocked">Cannot be used right now</span>
            ) : (
              <span className="pc-chip bk-ready">Ready</span>
            )}
          </div>
          <span className="pc-list-sub">
            {words ?? "A wallet on the published list for this policy"}, at {plural(req.minStreak, "check")} in a row or
            more. A confirmation lasts {duration(req.grantTtlSecs)}.
          </span>
          {req.list.problem && <span className="pc-error">{listProblemWords(req.list.problem)}</span>}
        </div>
        <div className="pc-stat">
          <span className="pc-stat-label">Latest list</span>
          <span className="pc-stat-value">{latest ? `Check ${groupDigits(latest.epoch)}` : "None"}</span>
          {latest && (
            <span className="pc-list-sub">
              {evidenceShort(latest.provenance)},{" "}
              {latest.revoked
                ? "withdrawn"
                : listLife(latest, overview.headBlock, overview.chainId, overview.listClock)}
            </span>
          )}
        </div>
        <div className="pc-stat">
          <span className="pc-stat-label">Customers asked</span>
          <span className="pc-stat-value">{groupDigits(req.counts.issued)}</span>
          <span className="pc-list-sub">
            {groupDigits(req.counts.confirmed)} confirmed, {groupDigits(req.counts.refused)} refused
          </span>
          {req.counts.turnedAway > 0 && (
            <span className="pc-list-sub">{groupDigits(req.counts.turnedAway)} turned away before being asked</span>
          )}
        </div>
      </div>
      <details>
        <summary>Details</summary>
        <div className="bk-req-body">
          <dl className="pc-dl">
            <div>
              <dt>Code</dt>
              <dd>
                <Mono>{req.action}</Mono>
                <div className="pc-hint">Your systems ask for a proof by this code, and the customer sees it.</div>
              </dd>
            </div>
            <div>
              <dt>Policy</dt>
              <dd>
                <Mono>{req.policyId}</Mono>
                {!words && (
                  <div className="pc-hint">
                    This build has no description for this policy. Ask whoever publishes the policy what it requires.
                  </div>
                )}
              </dd>
            </div>
            <div>
              <dt>Pinned rule fingerprint</dt>
              <dd>
                <Mono>{req.policyConfigHash}</Mono>
                <div className="pc-hint">
                  A list published under any other rule is refused, so the policy cannot change meaning under you.
                </div>
              </dd>
            </div>
            <div>
              <dt>Evidence accepted</dt>
              <dd>Lists with {evidenceShort(req.minProvenance)}, or stronger</dd>
            </div>
            <div>
              <dt>Set up</dt>
              <dd>{req.source === "config" ? "In the verifier's configuration file" : "In this console"}</dd>
            </div>
          </dl>
          {req.source === "config" ? (
            <p className="pc-note">To change or remove this requirement, edit the verifier's configuration file and restart it.</p>
          ) : confirming ? (
            <div className="pc-confirm">
              <p>
                Remove <strong>{req.label}</strong>? Customers who were asked but have not finished will be refused.
                Confirmations already given are kept.
              </p>
              {remove.error && (
                <span className="pc-error" role="alert">
                  {remove.error.message}
                </span>
              )}
              <div className="pc-actions">
                <button
                  type="button"
                  className="pc-btn small danger solid"
                  disabled={remove.isPending}
                  onClick={() => remove.mutate(req.action)}
                >
                  {remove.isPending ? "Removing…" : "Remove requirement"}
                </button>
                <button type="button" className="pc-btn small plain" onClick={() => setConfirming(false)}>
                  Keep it
                </button>
              </div>
            </div>
          ) : (
            <div className="pc-actions">
              <button type="button" className="pc-btn small danger" onClick={() => setConfirming(true)}>
                Remove
              </button>
              <span className="pc-hint">A requirement cannot be edited. To change one, add a new one and remove this.</span>
            </div>
          )}
        </div>
      </details>
    </li>
  );
}

export default function Requirements() {
  const overview = useOverview();
  const requirements = useRequirements();
  if (overview.error) return <ErrorCard error={overview.error} retry={() => void overview.refetch()} />;
  if (requirements.error) return <ErrorCard error={requirements.error} retry={() => void requirements.refetch()} />;
  if (!overview.data || !requirements.data) return <Loading what="requirements" />;
  const list = requirements.data.requirements;
  return (
    <main className="pc-main" style={{ paddingTop: 40, gap: 28 }}>
      <div className="pc-head-row">
        <div className="pc-head" style={{ flex: "1 1 420px", minWidth: 0 }}>
          <h1>Requirements</h1>
          <p className="pc-lede" style={{ maxWidth: "60ch" }}>
            A requirement is something you ask a customer to prove, such as qualifying for a card tier. Each one points
            at a policy: a published list of wallets that hold enough. The customer proves they control a wallet on that
            list without showing you which one.
          </p>
        </div>
        <Link to={`${BANK_ROOT}/new`} className="pc-btn primary">
          <svg aria-hidden="true" width="18" height="18" viewBox="0 0 18 18" fill="none" stroke="#fff" strokeWidth="2" strokeLinecap="round">
            <path d="M9 3.5v11" />
            <path d="M3.5 9h11" />
          </svg>
          <span>New requirement</span>
        </Link>
      </div>

      {list.length === 0 ? (
        <div className="pc-empty">
          <span className="pc-list-name">No requirements yet</span>
          <Link to={`${BANK_ROOT}/new`} className="pc-btn outline">
            Set up the first one
          </Link>
        </div>
      ) : (
        <ul className="pc-list">
          {list.map((req) => (
            <RequirementCard key={req.action} req={req} overview={overview.data} />
          ))}
        </ul>
      )}

      <p className="pc-note">
        You choose from policies that already exist. What a policy requires (which asset, how much, how often it is
        checked) is set by whoever publishes the policy, not here. Counts cover the most recent{" "}
        {groupDigits(requirements.data.countedOver)} requests.
      </p>
    </main>
  );
}
