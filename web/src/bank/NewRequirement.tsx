import { useState, type FormEvent } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useAddRequirement, useOverview, usePolicies, useRequirements } from "./api";
import {
  EVIDENCE,
  evidenceShort,
  listLife,
  parseRequirement,
  plural,
  policyWords,
  shortHex,
  suggestAction,
  type DraftErrors,
  type RequirementDraft,
} from "./bankModel";
import { groupDigits } from "../console/policyModel";
import { BANK_ROOT, ErrorCard, Loading, Mono } from "./shell";

const RANK = { operator_asserted: 0, balances_proven: 1, range_scan_proven: 2 } as const;

export default function NewRequirement() {
  const overview = useOverview();
  const policies = usePolicies();
  const existing = useRequirements();
  const add = useAddRequirement();
  const navigate = useNavigate();

  const [draft, setDraft] = useState<RequirementDraft>({
    label: "",
    action: "",
    policyId: "",
    minProvenance: "balances_proven",
    minStreak: "1",
    days: "30",
  });
  // Until the code is typed by hand it follows the name.
  const [actionTouched, setActionTouched] = useState(false);
  const [errors, setErrors] = useState<DraftErrors>({});

  if (overview.error) return <ErrorCard error={overview.error} retry={() => void overview.refetch()} />;
  if (policies.error) return <ErrorCard error={policies.error} retry={() => void policies.refetch()} />;
  if (!overview.data || !policies.data || !existing.data) return <Loading what="policies" />;

  const { chainId, headBlock, listClock } = overview.data;
  const list = policies.data.policies;
  const taken = existing.data.requirements.map((r) => r.action);
  const chosen = list.find((p) => p.policyId === draft.policyId) ?? null;
  // Changing a field clears the complaint about it.
  const set = (patch: Partial<RequirementDraft>) => {
    setDraft((d) => ({ ...d, ...patch }));
    setErrors((e) => {
      const next = { ...e };
      for (const key of Object.keys(patch) as (keyof RequirementDraft)[]) delete next[key];
      return next;
    });
  };

  function submit(event: FormEvent) {
    event.preventDefault();
    const parsed = parseRequirement(draft, list, taken);
    if ("errors" in parsed) {
      setErrors(parsed.errors);
      return;
    }
    setErrors({});
    add.mutate(parsed.value, { onSuccess: () => navigate(BANK_ROOT) });
  }

  const tooWeak = chosen !== null && RANK[chosen.provenance] < RANK[draft.minProvenance];
  const streak = Number(draft.minStreak) || 0;
  const days = Number(draft.days) || 0;

  return (
    <main className="pc-main">
      <Link to={BANK_ROOT} className="pc-back">
        ← Requirements
      </Link>
      <div className="pc-head">
        <h1>Set up a requirement</h1>
        <p className="pc-lede">
          Choose the policy a customer must be on, and how strict to be about the list behind it.
        </p>
      </div>

      <form className="pc-cols" onSubmit={submit} noValidate>
        <div className="pc-col-main">
          <section className="pc-card">
            <h2>What it is called</h2>
            <div className="pc-row">
              <div className="pc-field">
                <label className="pc-label" htmlFor="bk-label">
                  Name
                </label>
                <input
                  id="bk-label"
                  className="pc-input"
                  value={draft.label}
                  placeholder="Gold card tier"
                  aria-invalid={errors.label ? true : undefined}
                  onChange={(e) =>
                    set(
                      actionTouched
                        ? { label: e.target.value }
                        : { label: e.target.value, action: suggestAction(e.target.value) }
                    )
                  }
                />
                {errors.label ? <span className="pc-error">{errors.label}</span> : <span className="pc-hint">What your staff see.</span>}
              </div>
              <div className="pc-field">
                <label className="pc-label" htmlFor="bk-action">
                  Code
                </label>
                <input
                  id="bk-action"
                  className="pc-input mono"
                  value={draft.action}
                  placeholder="gold-card-tier"
                  aria-invalid={errors.action ? true : undefined}
                  onChange={(e) => {
                    setActionTouched(true);
                    set({ action: e.target.value });
                  }}
                />
                {errors.action ? (
                  <span className="pc-error">{errors.action}</span>
                ) : (
                  <span className="pc-hint">
                    Your systems ask for a proof by this code. The customer sees it and signs it, so it cannot be changed later.
                  </span>
                )}
              </div>
            </div>
          </section>

          <section className="pc-card">
            <h2>Which policy</h2>
            {list.length === 0 ? (
              <div className="pc-banner warn" role="status">
                <span>
                  The verifier cannot see a published list for any policy, so there is nothing to choose from. A policy
                  appears here once its publisher has published a list at the source the verifier is set to trust.
                </span>
              </div>
            ) : (
              <fieldset className="pc-fieldset">
                <legend className="pc-label">Policies with a published list</legend>
                <div className="pc-choices" style={{ flexDirection: "column" }}>
                  {list.map((p) => {
                    const words = policyWords(p.policyId, p.policy);
                    const on = p.policyId === draft.policyId;
                    return (
                      <label key={p.policyId} className={`pc-choice${on ? " on" : ""}`} style={{ flex: "none" }}>
                        <input type="radio" name="bk-policy" checked={on} onChange={() => set({ policyId: p.policyId })} />
                        <span className="pc-choice-text">
                          <span className="pc-choice-title">{words ?? `Policy ${shortHex(p.policyId)}`}</span>
                          <span className="pc-choice-desc">
                            Latest list: check {groupDigits(p.epoch)}, {evidenceShort(p.provenance)},{" "}
                            {p.revoked ? "withdrawn" : listLife(p, headBlock, chainId, listClock)}.
                          </span>
                          {!words && (
                            <span className="pc-choice-desc">
                              This build has no description for this policy. Ask whoever publishes the policy what it requires
                              before relying on it.
                            </span>
                          )}
                        </span>
                      </label>
                    );
                  })}
                </div>
                {errors.policyId && <span className="pc-error">{errors.policyId}</span>}
              </fieldset>
            )}
            <p className="pc-note">
              You cannot create a policy here. If none of these is the rule you need, ask whoever publishes policies for a new
              one.
            </p>
          </section>

          <section className="pc-card">
            <h2>How strict to be</h2>
            <fieldset className="pc-fieldset">
              <legend className="pc-label">Evidence accepted</legend>
              <div className="pc-choices" style={{ flexDirection: "column" }}>
                {EVIDENCE.map((e) => {
                  const on = e.code === draft.minProvenance;
                  return (
                    <label key={e.code} className={`pc-choice${on ? " on" : ""}`} style={{ flex: "none" }}>
                      <input type="radio" name="bk-evidence" checked={on} onChange={() => set({ minProvenance: e.code })} />
                      <span className="pc-choice-text">
                        <span className="pc-choice-title">{e.title}</span>
                        <span className="pc-choice-desc">{e.desc}</span>
                      </span>
                    </label>
                  );
                })}
              </div>
            </fieldset>
            {tooWeak && (
              <div className="pc-banner warn" role="status">
                <span>
                  The latest list for this policy has only {evidenceShort(chosen.provenance)}. You can still set this
                  up, but no customer can be asked until a stronger list is published.
                </span>
              </div>
            )}
            <div className="pc-row">
              <div className="pc-field">
                <label className="pc-label" htmlFor="bk-streak">
                  Checks in a row
                </label>
                <div className="pc-input-row">
                  <input
                    id="bk-streak"
                    className="pc-input"
                    inputMode="numeric"
                    value={draft.minStreak}
                    aria-invalid={errors.minStreak ? true : undefined}
                    onChange={(e) => set({ minStreak: e.target.value })}
                  />
                  <span className="pc-unit">or more</span>
                </div>
                {errors.minStreak ? (
                  <span className="pc-error">{errors.minStreak}</span>
                ) : (
                  <span className="pc-hint">
                    How many consecutive checks the wallet must have passed. 1 means the latest check alone.
                  </span>
                )}
              </div>
              <div className="pc-field">
                <label className="pc-label" htmlFor="bk-days">
                  A confirmation lasts
                </label>
                <div className="pc-input-row">
                  <input
                    id="bk-days"
                    className="pc-input"
                    inputMode="numeric"
                    value={draft.days}
                    aria-invalid={errors.days ? true : undefined}
                    onChange={(e) => set({ days: e.target.value })}
                  />
                  <span className="pc-unit">days</span>
                </div>
                {errors.days ? (
                  <span className="pc-error">{errors.days}</span>
                ) : (
                  <span className="pc-hint">After this the customer must prove again. Nothing re-checks them in between.</span>
                )}
              </div>
            </div>
          </section>

          {add.error && (
            <div className="pc-banner bad" role="alert">
              <span>
                {add.error.code === "policy_config_mismatch"
                  ? "The policy's rule changed while you were filling this in. Reload the page and review it again."
                  : add.error.message}
              </span>
            </div>
          )}
          <div className="pc-actions">
            <button type="submit" className="pc-btn primary" disabled={add.isPending || list.length === 0}>
              {add.isPending ? "Saving…" : "Save requirement"}
            </button>
            <Link to={BANK_ROOT} className="pc-btn plain">
              Cancel
            </Link>
          </div>
        </div>

        <aside className="pc-side">
          <div className="pc-side-dark">
            <h2>In plain words</h2>
            <p>
              {chosen ? (
                <>
                  A customer passes <strong>{draft.label.trim() || "this requirement"}</strong> by proving they control
                  a wallet that {(policyWords(chosen.policyId, chosen.policy) ?? "is on this policy's list").replace(/^Holds/, "holds")}
                  {streak > 1 ? `, at each of the last ${plural(streak, "check")}` : ""}. You then treat them as
                  confirmed for {plural(days, "day")}.
                </>
              ) : (
                "Choose a policy to see what a customer will have to prove."
              )}
            </p>
          </div>
          <div className="pc-side-part">
            <h2>What you will not learn</h2>
            <ul>
              <li>Which wallet the customer used, or how much it holds above the minimum.</li>
              <li>Whether the same wallet was used for another of your accounts.</li>
              <li>Whether the wallet still holds the amount today. The list says what was true at its check.</li>
            </ul>
          </div>
          {chosen && (
            <div className="pc-side-part">
              <h2>Pinned rule fingerprint</h2>
              <Mono>{chosen.policyConfigHash}</Mono>
              <span className="pc-hint">
                Saved with the requirement. A later list published under a different rule is refused.
              </span>
            </div>
          )}
          <div className="pc-side-foot">
            A requirement cannot be edited after it is saved, only removed.
          </div>
        </aside>
      </form>
    </main>
  );
}
