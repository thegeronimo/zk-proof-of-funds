import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { useCheck, useChecks, useOverview, useRequirements } from "./api";
import {
  STAGES,
  ago,
  dateTime,
  duration,
  evidenceShort,
  listLife,
  outcomeWords,
  plural,
  policyWords,
  shortHex,
  sourceWord,
  stageStates,
  type Check,
  type CheckStatus,
  type StageState,
} from "./bankModel";
import { groupDigits } from "../console/policyModel";
import { BANK_ROOT, ErrorCard, Loading, Mono, StatusChip } from "./shell";

const FILTERS: { key: CheckStatus | "all"; label: string }[] = [
  { key: "all", label: "All" },
  { key: "confirmed", label: "Confirmed" },
  { key: "refused", label: "Refused" },
  { key: "waiting", label: "Waiting" },
  { key: "expired", label: "Never completed" },
];

function reason(check: Check): string {
  switch (check.status) {
    case "confirmed":
      return check.grant?.status === "expired" ? "The confirmation has since run out." : "";
    case "refused":
      return outcomeWords(check.lastOutcome);
    case "waiting":
      return "Asked, no proof yet.";
    case "expired":
      return "The customer was asked but did not finish in time.";
  }
}

export function ChecksPage() {
  const checks = useChecks();
  const requirements = useRequirements();
  const [filter, setFilter] = useState<CheckStatus | "all">("all");
  if (checks.error) return <ErrorCard error={checks.error} retry={() => void checks.refetch()} />;
  if (!checks.data) return <Loading what="checks" />;
  const { now } = checks.data;
  const all = checks.data.checks;
  const away = checks.data.turnedAway ?? [];
  const shown = filter === "all" ? all : all.filter((c) => c.status === filter);
  const labelOf = (action: string) =>
    requirements.data?.requirements.find((r) => r.action === action)?.label ?? action;
  return (
    <main className="pc-main" style={{ paddingTop: 40, gap: 28 }}>
      <div className="pc-head">
        <h1>Checks</h1>
        <p className="pc-lede" style={{ maxWidth: "60ch" }}>
          Every time a customer was asked to prove a requirement, and what came of it. The newest {groupDigits(all.length)}{" "}
          are shown; the page refreshes itself.
        </p>
      </div>

      <div className="bk-filter" role="group" aria-label="Show">
        {FILTERS.map((f) => (
          <button key={f.key} type="button" aria-pressed={filter === f.key} onClick={() => setFilter(f.key)}>
            {f.label}
            {f.key !== "all" && ` (${groupDigits(all.filter((c) => c.status === f.key).length)})`}
          </button>
        ))}
      </div>

      {shown.length === 0 ? (
        <div className="pc-empty">
          <span className="pc-list-name">{all.length === 0 ? "No customer has been asked yet" : "Nothing matches"}</span>
          {all.length === 0 && (
            <p className="pc-note">A row appears here as soon as your site asks the verifier for a proof request.</p>
          )}
        </div>
      ) : (
        <section className="pc-card tight">
          <div className="pc-table-wrap">
            <table className="pc-table">
              <thead>
                <tr>
                  <th scope="col">Asked</th>
                  <th scope="col">Account reference</th>
                  <th scope="col">Requirement</th>
                  <th scope="col">Result</th>
                  <th scope="col">Why</th>
                </tr>
              </thead>
              <tbody>
                {shown.map((c) => {
                  const to = `${BANK_ROOT}/checks/${c.challenge}`;
                  return (
                    <tr key={c.challenge} className="bk-rowlink">
                      <td>
                        <Link to={to} title={dateTime(c.issuedAt)}>
                          {ago(c.issuedAt, now)}
                        </Link>
                      </td>
                      <td>
                        <Link to={to} tabIndex={-1}>
                          <Mono>{shortHex(c.accountRef)}</Mono>
                        </Link>
                      </td>
                      <td className="strong">
                        <Link to={to} tabIndex={-1}>
                          {labelOf(c.action)}
                        </Link>
                      </td>
                      <td>
                        <Link to={to} tabIndex={-1}>
                          <StatusChip status={c.status} />
                        </Link>
                      </td>
                      <td>
                        <Link to={to} tabIndex={-1} style={{ whiteSpace: "normal", minWidth: 220 }}>
                          {reason(c) || " "}
                        </Link>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {away.length > 0 && (
        <section className="pc-card tight" aria-labelledby="bk-away">
          <h2 id="bk-away" style={{ fontSize: 20, margin: "0 0 4px" }}>
            Turned away before being asked
          </h2>
          <p className="pc-note" style={{ margin: "0 0 12px" }}>
            These customers pressed the button on your site, and the verifier would not issue a request. No proof was
            made, so there is no check to open.
          </p>
          <div className="pc-table-wrap">
            <table className="pc-table">
              <thead>
                <tr>
                  <th scope="col">When</th>
                  <th scope="col">Account reference</th>
                  <th scope="col">Requirement</th>
                  <th scope="col">Why</th>
                </tr>
              </thead>
              <tbody>
                {away.map((t, i) => (
                  <tr key={`${t.at}-${t.accountRef}-${i}`}>
                    <td title={dateTime(t.at)}>{ago(t.at, now)}</td>
                    <td>
                      <Mono>{shortHex(t.accountRef)}</Mono>
                    </td>
                    <td className="strong">{labelOf(t.action)}</td>
                    <td style={{ whiteSpace: "normal", minWidth: 220 }}>{outcomeWords(t.reason)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      <p className="pc-note">
        The account reference is a one-way fingerprint of your own account ID, so it can be matched against your
        records but does not name the customer here. Nothing in this log comes from the customer's wallet.
      </p>
      <p className="pc-note">
        Under Checks, a refusal is recorded only when a readable proof reached the verifier. A proof that was cut short on the way
        back, or could not be read at all, leaves no trace: the customer shows as waiting, then as never completed.
      </p>
    </main>
  );
}

const MARK: Record<StageState, { glyph: string; label: string }> = {
  passed: { glyph: "✓", label: "Passed" },
  failed: { glyph: "✕", label: "Failed" },
  "not-reached": { glyph: "–", label: "Not reached" },
  unknown: { glyph: "?", label: "Not known" },
};

const LIMITS = [
  "Which wallet the customer used, or how much it holds above the minimum.",
  "What the wallet holds now. The list records what was true at its check, and a confirmation is not re-checked while it lasts.",
  "That the wallet belongs to one account only. The same wallet can confirm any number of your accounts.",
  "That the account holder controls the wallet. Someone else can complete the step for them if handed the request link.",
];

export function CheckDetailPage() {
  const { challenge = "" } = useParams();
  const detail = useCheck(challenge);
  const overview = useOverview();
  const requirements = useRequirements();
  if (detail.error) {
    return detail.error.code === "unknown_challenge" || detail.error.code === "bad_request" ? (
      <main className="pc-main narrow">
        <section className="pc-card">
          <h1 style={{ fontSize: 26 }}>No such check</h1>
          <p className="pc-lede">The verifier has no request with this reference.</p>
          <Link to={`${BANK_ROOT}/checks`} className="pc-btn outline" style={{ alignSelf: "flex-start" }}>
            All checks
          </Link>
        </section>
      </main>
    ) : (
      <ErrorCard error={detail.error} retry={() => void detail.refetch()} />
    );
  }
  if (!detail.data || !overview.data) return <Loading what="the check" />;

  const { check, attempts, request, listNow, headBlock, now } = detail.data;
  const label = requirements.data?.requirements.find((r) => r.action === check.action)?.label ?? check.action;
  // The submission that decided it: the grant if there was one, else the latest.
  const deciding = attempts.find((a) => a.outcome === "granted") ?? attempts[attempts.length - 1] ?? null;
  const states = deciding ? stageStates(deciding.outcome) : null;
  const words = policyWords(check.policyId);

  const headline: Record<CheckStatus, string> = {
    confirmed: "The customer proved they meet this requirement.",
    refused: outcomeWords(check.lastOutcome),
    waiting: `The customer has been asked. The request stays open for another ${duration(Math.max(0, check.expiresAt - now))}.`,
    expired: "The customer was asked but did not send a proof before the request ran out.",
  };

  return (
    <main className="pc-main">
      <Link to={`${BANK_ROOT}/checks`} className="pc-back">
        ← Checks
      </Link>
      <div className="pc-head">
        <div className="pc-title-row">
          <h1>{label}</h1>
          <StatusChip status={check.status} big />
        </div>
        <p className="pc-lede">{headline[check.status]}</p>
      </div>

      <div className="pc-cols">
        <div className="pc-col-main">
          <section className="pc-card">
            <h2>What was checked</h2>
            {states ? (
              <ol className="bk-stages">
                {STAGES.map((stage, i) => (
                  <li key={stage.title}>
                    <span className={`bk-mark ${states[i]}`} role="img" aria-label={MARK[states[i]].label}>
                      {MARK[states[i]].glyph}
                    </span>
                    <span className="bk-stage-t">
                      <strong>{stage.title}</strong>
                      <span>{stage.desc}</span>
                      {states[i] === "failed" && deciding && <span className="bk-why">{outcomeWords(deciding.outcome)}</span>}
                    </span>
                  </li>
                ))}
              </ol>
            ) : (
              <p className="pc-note">No proof has been sent in for this request, so nothing has been checked.</p>
            )}
            {states && states[0] === "unknown" && deciding && (
              <p className="pc-note">{outcomeWords(deciding.outcome)}</p>
            )}
            {states && (
              <p className="pc-note">
                The checks run in this order and stop at the first that fails, so the ones after it were not reached.
              </p>
            )}
          </section>

          <section className="pc-card">
            <h2>Record</h2>
            <dl className="pc-dl">
              <div>
                <dt>Account reference</dt>
                <dd>
                  <Mono>{check.accountRef}</Mono>
                </dd>
              </div>
              <div>
                <dt>Request reference</dt>
                <dd>
                  <Mono>{check.challenge}</Mono>
                </dd>
              </div>
              <div>
                <dt>Asked</dt>
                <dd>{dateTime(check.issuedAt)}</dd>
              </div>
              <div>
                <dt>Request open until</dt>
                <dd>{dateTime(check.expiresAt)}</dd>
              </div>
              {check.grant && (
                <>
                  <div>
                    <dt>Confirmed</dt>
                    <dd>{dateTime(check.grant.grantedAt)}</dd>
                  </div>
                  <div>
                    <dt>Confirmation lasts until</dt>
                    <dd>
                      {dateTime(check.grant.expiresAt)}
                      {check.grant.status === "expired" && " (run out)"}
                    </dd>
                  </div>
                </>
              )}
              <div>
                <dt>Requirement code</dt>
                <dd>
                  <Mono>{check.action}</Mono>
                  {detail.data.requirement === null && <div className="pc-hint">This requirement has since been removed.</div>}
                </dd>
              </div>
              <div>
                <dt>Policy</dt>
                <dd>
                  {words && <div>{words}</div>}
                  <Mono>{check.policyId}</Mono>
                </dd>
              </div>
              <div>
                <dt>List used</dt>
                <dd>
                  Check {groupDigits(check.epoch)}, {plural(check.minStreak, "check")} in a row or more
                  <div>
                    <Mono>{request.solventSetRoot}</Mono>
                  </div>
                  <div className="pc-hint">
                    {listNow
                      ? `Now: ${evidenceShort(listNow.provenance)}, ${listNow.revoked ? "withdrawn" : listLife(listNow, headBlock, request.chainId, overview.data.listClock)}.`
                      : "The verifier can no longer see this list."}
                  </div>
                </dd>
              </div>
              <div>
                <dt>List source</dt>
                <dd>
                  Chain {request.chainId}, {sourceWord(overview.data)} <Mono>{request.oracle}</Mono>
                </dd>
              </div>
            </dl>
          </section>

          {attempts.length > 0 && (
            <section className="pc-card">
              <h2>Proofs sent in</h2>
              <div className="pc-table-wrap">
                <table className="pc-table">
                  <thead>
                    <tr>
                      <th scope="col">When</th>
                      <th scope="col">Outcome</th>
                    </tr>
                  </thead>
                  <tbody>
                    {attempts.map((a, i) => (
                      <tr key={i}>
                        <td>{dateTime(a.at)}</td>
                        <td>
                          {outcomeWords(a.outcome)} <span className="pc-muted">({a.outcome})</span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <p className="pc-note">
                Only the outcome and the time are kept. The proof itself is not stored, and it carried nothing about the
                wallet.
              </p>
            </section>
          )}
        </div>

        <aside className="pc-col-side">
          <section className="pc-card tight">
            <h2>What a confirmation does not tell you</h2>
            <ul className="bk-limits">
              {LIMITS.map((text) => (
                <li key={text}>{text}</li>
              ))}
            </ul>
          </section>
        </aside>
      </div>
    </main>
  );
}
