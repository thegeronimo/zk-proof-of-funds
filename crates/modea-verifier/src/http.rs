//! Axum HTTP API.

use crate::config::{parse_hex, parse_hex_array, PROOF_SYSTEM};
use crate::error::VerifyError;
use crate::service::{GrantView, Submission, Verifier};
use crate::store::Grant;
use axum::extract::rejection::JsonRejection;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::Arc;

/// Identifies the logged-in customer account of a request. How a bank
/// authenticates its customers (session cookie, mTLS from its own frontend,
/// …) is the bank's business; plug it in here.
pub trait Authenticator: Send + Sync {
    /// The stable account id of the caller.
    fn authenticate(&self, headers: &HeaderMap) -> Result<String, VerifyError>;
}

/// DEMO STAND-IN, NOT AUTHENTICATION: trusts the `x-account-id` header.
/// Anyone who can reach the port can claim any account. Replace it with the
/// bank's real session authentication before any deployment.
pub struct DemoHeaderAuthenticator;

impl Authenticator for DemoHeaderAuthenticator {
    fn authenticate(&self, headers: &HeaderMap) -> Result<String, VerifyError> {
        headers
            .get("x-account-id")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .ok_or(VerifyError::Unauthenticated)
    }
}

/// Environment variable holding the secret the bank's own server sends with
/// every customer-route call. Set it whenever the service can be reached by
/// anything other than that server.
pub const BACKEND_TOKEN_ENV: &str = "ZKPOF_MODEA_BACKEND_TOKEN";

/// Accepts a call only if it carries `Authorization: Bearer <token>`, then
/// takes the account from `x-account-id`. The token shows the call comes
/// from the bank's own server, which is the one place that knows which
/// customer is signed in. It does not authenticate customers itself.
pub struct BackendTokenAuthenticator {
    token_digest: [u8; 32],
}

impl BackendTokenAuthenticator {
    /// `token` must be non-empty.
    pub fn new(token: &str) -> Self {
        assert!(!token.is_empty(), "a backend token must not be empty");
        Self { token_digest: Sha256::digest(token.as_bytes()).into() }
    }
}

impl Authenticator for BackendTokenAuthenticator {
    fn authenticate(&self, headers: &HeaderMap) -> Result<String, VerifyError> {
        let supplied = headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .ok_or(VerifyError::Unauthenticated)?;
        // Compare digests, so the time taken does not show where the tokens differ.
        let digest: [u8; 32] = Sha256::digest(supplied.as_bytes()).into();
        let diff = digest.iter().zip(self.token_digest.iter()).fold(0u8, |acc, (a, b)| acc | (a ^ b));
        if diff != 0 {
            return Err(VerifyError::Unauthenticated);
        }
        DemoHeaderAuthenticator.authenticate(headers)
    }
}

#[derive(Clone)]
pub struct AppState {
    pub verifier: Arc<Verifier>,
    pub auth: Arc<dyn Authenticator>,
}

impl IntoResponse for VerifyError {
    fn into_response(self) -> Response {
        let body = json!({ "error": { "code": self.code(), "message": self.to_string() } });
        (self.status(), Json(body)).into_response()
    }
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/v1/requests", post(issue))
        .route("/v1/proofs", post(submit))
        .route("/v1/grants", get(grants))
        .with_state(state)
}

fn h(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}

fn grant_json(g: &Grant, expired: bool) -> Value {
    json!({
        "id": g.id,
        "action": g.action,
        "policyId": h(&g.policy_id),
        "epoch": g.epoch,
        "grantedAt": g.granted_at,
        "expiresAt": g.expires_at,
        "status": if expired { "expired" } else { "active" },
    })
}

fn body<T>(r: Result<Json<T>, JsonRejection>) -> Result<T, VerifyError> {
    r.map(|Json(v)| v).map_err(|e| VerifyError::BadRequest(e.body_text()))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IssueBody {
    action: String,
}

async fn issue(
    State(st): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<IssueBody>, JsonRejection>,
) -> Result<Json<Value>, VerifyError> {
    let account = st.auth.authenticate(&headers)?;
    let b = body(payload)?;
    let issued = st.verifier.issue_request(&account, &b.action)?;
    Ok(Json(json!({
        "request": issued.request,
        "typedData": issued.request.typed_data_json(),
        "digest": h(&issued.request.digest()),
        "statementVersion": issued.statement_version,
        "proofSystem": PROOF_SYSTEM,
    })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ProofBody {
    challenge: String,
    proof: String,
    #[serde(default)]
    public_inputs: Option<String>,
    #[serde(default)]
    action: Option<String>,
    /// Present in the standalone prover's bundle. Must be the statement
    /// version this service issues; the per-challenge stored version is
    /// still what the proof is checked under.
    #[serde(default)]
    statement_version: Option<u32>,
}

async fn submit(
    State(st): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<ProofBody>, JsonRejection>,
) -> Result<Json<Value>, VerifyError> {
    let account = st.auth.authenticate(&headers)?;
    let b = body(payload)?;
    if b.statement_version.is_some_and(|v| v != zk_pof_modea_core::mode_a::STATEMENT_VERSION) {
        return Err(VerifyError::StatementNotApproved);
    }
    let bad = |what: &'static str| move |e: String| VerifyError::BadRequest(format!("{what}: {e}"));
    let sub = Submission {
        challenge: parse_hex_array(&b.challenge).map_err(bad("challenge"))?,
        proof: parse_hex(&b.proof).map_err(bad("proof"))?,
        public_inputs: b.public_inputs.as_deref().map(parse_hex).transpose().map_err(bad("publicInputs"))?,
        action: b.action,
    };
    let verifier = st.verifier.clone();
    // Proof verification runs a subprocess; keep it off the async workers.
    let grant = tokio::task::spawn_blocking(move || verifier.submit_proof(&account, &sub))
        .await
        .map_err(VerifyError::internal)??;
    Ok(Json(json!({ "grant": grant_json(&grant, false) })))
}

async fn grants(State(st): State<AppState>, headers: HeaderMap) -> Result<Json<Value>, VerifyError> {
    let account = st.auth.authenticate(&headers)?;
    let list: Vec<Value> = st
        .verifier
        .grants(&account)?
        .iter()
        .map(|GrantView { grant, expired }| grant_json(grant, *expired))
        .collect();
    Ok(Json(json!({ "grants": list })))
}
