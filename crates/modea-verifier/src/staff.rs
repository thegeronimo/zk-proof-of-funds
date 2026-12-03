//! Staff API: what the bank's own staff console reads and changes.
//!
//! Kept apart from the customer API on purpose. The customer routes live
//! under `/v1/` and a bank's frontend typically proxies that whole prefix
//! from the customer's browser; these live under `/staff/v1/` and are only
//! mounted when a staff token is configured (`ZKPOF_MODEA_STAFF_TOKEN`).
//! Every route requires `Authorization: Bearer <token>`.
//!
//! The token is a stand-in for the bank's real staff sign-in, in the same
//! way `DemoHeaderAuthenticator` is a stand-in for customer sign-in.
//!
//! Nothing here returns proof bytes, public inputs or anything about a
//! wallet: the service never had the last, and does not keep the first two.

use crate::config::{parse_hex_array, Provenance, TierConfig, PROOF_SYSTEM};
use crate::error::VerifyError;
use crate::roots::RootRecord;
use crate::service::Verifier;
use crate::store::{CheckRow, StoredRequirement, OUTCOME_GRANTED};
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Query, State};
use axum::http::{header::AUTHORIZATION, HeaderMap};
use axum::routing::{delete, get};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::Arc;

/// Environment variable holding the staff token. Unset or empty: the staff
/// routes are not mounted at all.
pub const STAFF_TOKEN_ENV: &str = "ZKPOF_MODEA_STAFF_TOKEN";

const MAX_CHECKS: u32 = 500;
/// How many of the newest requests the per-requirement totals are counted over.
const COUNT_WINDOW: u32 = 5000;

/// A requirement as staff submit it.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NewRequirement {
    /// What a successful proof unlocks, e.g. `card-tier:gold`. The customer
    /// sees and signs this string.
    pub action: String,
    /// The name staff see.
    pub label: String,
    pub policy_id: String,
    /// The rule fingerprint staff reviewed. Must be the one the latest
    /// published list carries.
    pub policy_config_hash: String,
    pub min_streak: u32,
    pub min_provenance: Provenance,
    pub grant_ttl_secs: u64,
}

fn h(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}

fn bad(msg: impl Into<String>) -> VerifyError {
    VerifyError::BadRequest(msg.into())
}

fn provenance_str(p: Provenance) -> &'static str {
    match p {
        Provenance::OperatorAsserted => "operator_asserted",
        Provenance::BalancesProven => "balances_proven",
        Provenance::RangeScanProven => "range_scan_proven",
    }
}

fn tier_json(t: &TierConfig) -> Value {
    json!({
        "action": t.action,
        "policyId": h(&t.policy_id),
        "policyConfigHash": h(&t.policy_config_hash),
        "minStreak": t.min_streak,
        "minProvenance": provenance_str(t.min_provenance),
        "grantTtlSecs": t.grant_ttl_secs,
    })
}

fn root_json(r: &RootRecord) -> Value {
    json!({
        "policyId": h(&r.policy_id),
        "epoch": r.epoch,
        "root": h(&r.root),
        "policyConfigHash": h(&r.policy_config_hash),
        "provenance": provenance_str(r.provenance),
        "validUntil": r.valid_until,
        "revoked": r.revoked,
        "finalized": r.finalized,
    })
}

impl Verifier {
    /// Every requirement: the config file's first, then the ones staff added.
    fn all_requirements(&self) -> Vec<(TierConfig, Option<StoredRequirement>)> {
        let mut out: Vec<_> = self.cfg.tiers.iter().map(|t| (t.clone(), None)).collect();
        out.extend(self.added.read().unwrap().iter().map(|r| (r.tier.clone(), Some(r.clone()))));
        out
    }

    /// The latest list for a tier's policy and why, if at all, a request
    /// could not be issued against it right now.
    fn list_state(&self, tier: &TierConfig) -> Result<Value, VerifyError> {
        let latest = self.roots.latest(&tier.policy_id).map_err(VerifyError::internal)?;
        Ok(match latest {
            None => json!({ "latest": null, "problem": VerifyError::RootNotFound.code() }),
            Some(rec) => {
                let problem = self.check_root(tier, &rec, rec.epoch).err().map(|e| e.code());
                json!({ "latest": root_json(&rec), "problem": problem })
            }
        })
    }

    fn check_status(&self, row: &CheckRow, now: u64) -> &'static str {
        if row.grant.is_some() {
            "confirmed"
        } else if row.last_outcome.as_deref().is_some_and(|o| o != OUTCOME_GRANTED) {
            "refused"
        } else if now > row.request.expiry {
            "expired"
        } else {
            "waiting"
        }
    }

    fn check_json(&self, row: &CheckRow, now: u64) -> Value {
        json!({
            "challenge": h(&row.request.challenge),
            // The account field is SHA-256 of the bank's own account id. It
            // is a reference the bank can match, not a customer name.
            "accountRef": format!("0x{}", row.account),
            "action": row.request.action,
            "policyId": h(&row.request.policy_id),
            "epoch": row.request.epoch,
            "minStreak": row.request.min_streak,
            "issuedAt": row.issued_at,
            "expiresAt": row.request.expiry,
            "status": self.check_status(row, now),
            "attempts": row.attempts,
            "lastOutcome": row.last_outcome,
            "lastAttemptAt": row.last_attempt_at,
            "grant": row.grant.as_ref().map(|g| json!({
                "id": g.id,
                "grantedAt": g.granted_at,
                "expiresAt": g.expires_at,
                "status": if now >= g.expires_at { "expired" } else { "active" },
            })),
        })
    }

    pub fn staff_overview(&self) -> Result<Value, VerifyError> {
        Ok(json!({
            "relyingParty": self.cfg.relying_party,
            "chainId": self.cfg.chain_id,
            "oracle": h(&self.cfg.oracle),
            "requestTtlSecs": self.cfg.request_ttl_secs,
            "headBlock": self.roots.head_block().map_err(VerifyError::internal)?,
            // What `headBlock` and every list's `validUntil` count in:
            // `block` (a chain) or `unix` (a publisher-signed log, where
            // `oracle` is the publisher key's address).
            "listClock": match self.roots.clock() {
                crate::roots::ListClock::Block => "block",
                crate::roots::ListClock::UnixTime => "unix",
            },
            "now": self.clock.now_unix(),
            "statement": {
                "version": self.identity.statement_version,
                "proofSystem": PROOF_SYSTEM,
                "bbVersion": self.identity.bb_version,
                "vkSha256": self.identity.vk_sha256,
            },
        }))
    }

    pub fn staff_requirements(&self) -> Result<Value, VerifyError> {
        let now = self.clock.now_unix();
        let rows = self.store.checks(COUNT_WINDOW)?;
        let away = self.store.turned_away(COUNT_WINDOW)?;
        let mut list = Vec::new();
        for (tier, stored) in self.all_requirements() {
            let (mut issued, mut confirmed, mut refused) = (0u32, 0u32, 0u32);
            for row in rows.iter().filter(|r| r.request.action == tier.action) {
                issued += 1;
                match self.check_status(row, now) {
                    "confirmed" => confirmed += 1,
                    "refused" => refused += 1,
                    _ => {}
                }
            }
            let mut v = tier_json(&tier);
            let o = v.as_object_mut().expect("tier_json is an object");
            o.insert("label".into(), json!(stored.as_ref().map_or(tier.action.as_str(), |s| s.label.as_str())));
            o.insert("source".into(), json!(if stored.is_some() { "staff" } else { "config" }));
            o.insert("createdAt".into(), json!(stored.as_ref().map(|s| s.created_at)));
            o.insert("list".into(), self.list_state(&tier)?);
            let turned_away = away.iter().filter(|t| t.action == tier.action).count();
            o.insert(
                "counts".into(),
                json!({ "issued": issued, "confirmed": confirmed, "refused": refused, "turnedAway": turned_away }),
            );
            list.push(v);
        }
        Ok(json!({ "requirements": list, "countedOver": COUNT_WINDOW }))
    }

    /// The policies this service can see a published list for.
    pub fn staff_policies(&self) -> Result<Value, VerifyError> {
        let mut list = Vec::new();
        for id in self.roots.policies().map_err(VerifyError::internal)? {
            if let Some(rec) = self.roots.latest(&id).map_err(VerifyError::internal)? {
                if rec.chain_id == self.cfg.chain_id && rec.oracle == self.cfg.oracle {
                    let mut v = root_json(&rec);
                    // What the policy requires, when the source says (a signed log does).
                    let doc = self.roots.policy_doc(&id).map_err(VerifyError::internal)?;
                    v.as_object_mut().expect("root_json is an object").insert("policy".into(), json!(doc));
                    list.push(v);
                }
            }
        }
        Ok(json!({ "policies": list, "headBlock": self.roots.head_block().map_err(VerifyError::internal)? }))
    }

    pub fn add_requirement(&self, new: &NewRequirement) -> Result<Value, VerifyError> {
        let action = new.action.trim();
        let label = new.label.trim();
        if action.is_empty() || action.len() > 64 {
            return Err(bad("action must be 1 to 64 characters"));
        }
        if !action.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '_' | '-' | '.')) {
            return Err(bad("action may contain only letters, digits and : _ - ."));
        }
        if label.is_empty() || label.chars().count() > 80 {
            return Err(bad("label must be 1 to 80 characters"));
        }
        if new.min_streak == 0 {
            return Err(bad("minStreak must be at least 1"));
        }
        if new.grant_ttl_secs == 0 {
            return Err(bad("grantTtlSecs must be positive"));
        }
        let tier = TierConfig {
            action: action.to_string(),
            policy_id: parse_hex_array(&new.policy_id).map_err(|e| bad(format!("policyId: {e}")))?,
            policy_config_hash: parse_hex_array(&new.policy_config_hash)
                .map_err(|e| bad(format!("policyConfigHash: {e}")))?,
            min_streak: new.min_streak,
            min_provenance: new.min_provenance,
            grant_ttl_secs: new.grant_ttl_secs,
        };
        // The policy must be one this service can see a list for, on the
        // configured chain and oracle, and the fingerprint staff reviewed
        // must be the one that list carries. Expiry, revocation and backing
        // are not required now: they are checked on every request and proof.
        let rec = self.roots.latest(&tier.policy_id).map_err(VerifyError::internal)?.ok_or(VerifyError::RootNotFound)?;
        if rec.chain_id != self.cfg.chain_id || rec.oracle != self.cfg.oracle {
            return Err(VerifyError::WrongEligibilitySource);
        }
        if rec.policy_config_hash != tier.policy_config_hash {
            return Err(VerifyError::PolicyConfigMismatch);
        }

        let stored = StoredRequirement { tier, label: label.to_string(), created_at: self.clock.now_unix() };
        let mut added = self.added.write().unwrap();
        if self.cfg.tier(action).is_some() || added.iter().any(|r| r.tier.action == action) {
            return Err(bad("a requirement with this action already exists"));
        }
        if !self.store.insert_requirement(&stored)? {
            return Err(bad("a requirement with this action already exists"));
        }
        tracing::info!(action = %stored.tier.action, "staff added a requirement");
        let out = tier_json(&stored.tier);
        added.push(stored);
        Ok(out)
    }

    /// Remove a requirement staff added. Grants already given are kept;
    /// requests still outstanding for it can no longer be completed.
    pub fn remove_requirement(&self, action: &str) -> Result<(), VerifyError> {
        if self.cfg.tier(action).is_some() {
            return Err(bad("this requirement is set in the service's configuration file and cannot be removed here"));
        }
        let mut added = self.added.write().unwrap();
        if !self.store.delete_requirement(action)? {
            return Err(VerifyError::UnknownAction);
        }
        added.retain(|r| r.tier.action != action);
        tracing::info!(%action, "staff removed a requirement");
        Ok(())
    }

    pub fn staff_checks(&self, limit: u32) -> Result<Value, VerifyError> {
        let now = self.clock.now_unix();
        let rows = self.store.checks(limit.clamp(1, MAX_CHECKS))?;
        let list: Vec<Value> = rows.iter().map(|r| self.check_json(r, now)).collect();
        // Customers refused a request: there is no challenge, so these are
        // not checks and are listed apart.
        let away: Vec<Value> = self
            .store
            .turned_away(limit.clamp(1, MAX_CHECKS))?
            .iter()
            .map(|t| json!({ "accountRef": format!("0x{}", t.account), "action": t.action, "reason": t.reason, "at": t.at }))
            .collect();
        Ok(json!({ "checks": list, "turnedAway": away, "now": now }))
    }

    pub fn staff_check(&self, challenge: &[u8; 32]) -> Result<Value, VerifyError> {
        let now = self.clock.now_unix();
        let row = self.store.check(challenge)?.ok_or(VerifyError::UnknownChallenge)?;
        let attempts: Vec<Value> = self
            .store
            .attempts(challenge)?
            .iter()
            .map(|a| json!({ "outcome": a.outcome, "at": a.at }))
            .collect();
        let tier = self.tier(&row.request.action);
        let list_now = self.roots.entry(&row.request.policy_id, row.request.epoch).map_err(VerifyError::internal)?;
        Ok(json!({
            "check": self.check_json(&row, now),
            "request": {
                "relyingParty": row.request.relying_party,
                "chainId": row.request.chain_id,
                "oracle": h(&row.request.oracle),
                "solventSetRoot": h(&row.request.solvent_set_root),
            },
            "attempts": attempts,
            "requirement": tier.as_ref().map(tier_json),
            "listNow": list_now.as_ref().map(root_json),
            "headBlock": self.roots.head_block().map_err(VerifyError::internal)?,
            "now": now,
        }))
    }
}

#[derive(Clone)]
struct StaffState {
    verifier: Arc<Verifier>,
    token_digest: [u8; 32],
}

impl StaffState {
    /// Compares digests, so the comparison does not depend on where the
    /// supplied token first differs from the real one.
    fn authorize(&self, headers: &HeaderMap) -> Result<(), VerifyError> {
        let supplied = headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .ok_or(VerifyError::Unauthenticated)?;
        let digest: [u8; 32] = Sha256::digest(supplied.as_bytes()).into();
        let diff = digest.iter().zip(self.token_digest.iter()).fold(0u8, |acc, (a, b)| acc | (a ^ b));
        if diff == 0 { Ok(()) } else { Err(VerifyError::Unauthenticated) }
    }
}

/// The staff routes, to be merged into the service's router. `token` must be
/// non-empty; callers that have no token must not mount this at all.
pub fn staff_router(verifier: Arc<Verifier>, token: &str) -> Router {
    assert!(!token.is_empty(), "staff routes must not be mounted without a token");
    let state = StaffState { verifier, token_digest: Sha256::digest(token.as_bytes()).into() };
    Router::new()
        .route("/staff/v1/overview", get(overview))
        .route("/staff/v1/policies", get(policies))
        .route("/staff/v1/requirements", get(requirements).post(add_requirement))
        .route("/staff/v1/requirements/:action", delete(remove_requirement))
        .route("/staff/v1/checks", get(checks))
        .route("/staff/v1/checks/:challenge", get(check))
        .with_state(state)
}

async fn overview(State(st): State<StaffState>, headers: HeaderMap) -> Result<Json<Value>, VerifyError> {
    st.authorize(&headers)?;
    st.verifier.staff_overview().map(Json)
}

async fn policies(State(st): State<StaffState>, headers: HeaderMap) -> Result<Json<Value>, VerifyError> {
    st.authorize(&headers)?;
    st.verifier.staff_policies().map(Json)
}

async fn requirements(State(st): State<StaffState>, headers: HeaderMap) -> Result<Json<Value>, VerifyError> {
    st.authorize(&headers)?;
    st.verifier.staff_requirements().map(Json)
}

async fn add_requirement(
    State(st): State<StaffState>,
    headers: HeaderMap,
    payload: Result<Json<NewRequirement>, JsonRejection>,
) -> Result<Json<Value>, VerifyError> {
    st.authorize(&headers)?;
    let Json(new) = payload.map_err(|e| bad(e.body_text()))?;
    Ok(Json(json!({ "requirement": st.verifier.add_requirement(&new)? })))
}

async fn remove_requirement(
    State(st): State<StaffState>,
    headers: HeaderMap,
    Path(action): Path<String>,
) -> Result<Json<Value>, VerifyError> {
    st.authorize(&headers)?;
    st.verifier.remove_requirement(&action)?;
    Ok(Json(json!({ "removed": action })))
}

#[derive(Deserialize)]
struct ChecksQuery {
    limit: Option<u32>,
}

async fn checks(
    State(st): State<StaffState>,
    headers: HeaderMap,
    Query(q): Query<ChecksQuery>,
) -> Result<Json<Value>, VerifyError> {
    st.authorize(&headers)?;
    st.verifier.staff_checks(q.limit.unwrap_or(100)).map(Json)
}

async fn check(
    State(st): State<StaffState>,
    headers: HeaderMap,
    Path(challenge): Path<String>,
) -> Result<Json<Value>, VerifyError> {
    st.authorize(&headers)?;
    let challenge = parse_hex_array(&challenge).map_err(|e| bad(format!("challenge: {e}")))?;
    st.verifier.staff_check(&challenge).map(Json)
}
