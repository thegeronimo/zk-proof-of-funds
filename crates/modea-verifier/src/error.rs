//! Rejection reasons. One variant per reason, each with a stable `code`.

use axum::http::StatusCode;

#[derive(Debug, thiserror::Error)]
pub enum VerifyError {
    #[error("caller is not authenticated")]
    Unauthenticated,
    #[error("malformed request: {0}")]
    BadRequest(String),
    #[error("no tier is configured for this action")]
    UnknownAction,
    #[error("no such challenge")]
    UnknownChallenge,
    #[error("this challenge was not issued to the authenticated account")]
    ChallengeWrongAccount,
    #[error("this challenge has already been used")]
    ChallengeUsed,
    #[error("this challenge has expired")]
    ChallengeExpired,
    #[error("the request was issued for a different action than the one claimed")]
    ActionMismatch,
    #[error("the request names a different relying party")]
    WrongRelyingParty,
    #[error("the request or root is not from the configured chain and oracle deployment")]
    WrongEligibilitySource,
    #[error("the request's policy is not the policy of the claimed tier")]
    PolicyMismatch,
    #[error("the root was published under a different policy configuration")]
    PolicyConfigMismatch,
    #[error("the request's minimum streak is below what the tier requires")]
    StreakBelowTier,
    #[error("the statement version, proof system, public-input schema or verification key is not approved")]
    StatementNotApproved,
    #[error("no root is published for this policy epoch")]
    RootNotFound,
    #[error("the published root for this epoch differs from the one in the request")]
    RootChanged,
    #[error("the root has been revoked")]
    RootRevoked,
    #[error("the root has expired")]
    RootExpired,
    #[error("the root is not yet at accepted finality")]
    RootNotFinal,
    #[error("the root's provenance is below the tier's minimum")]
    ProvenanceTooLow,
    #[error("supplied public inputs differ from the ones this request defines")]
    PublicInputsMismatch,
    #[error("the proof is not a well-formed zero-knowledge proof for this statement")]
    ProofMalformed,
    #[error("the proof does not verify for this request")]
    ProofInvalid,
    /// Detail is logged server-side and never returned to the caller.
    #[error("internal error")]
    Internal(String),
}

impl VerifyError {
    /// Stable machine-readable code.
    pub fn code(&self) -> &'static str {
        use VerifyError::*;
        match self {
            Unauthenticated => "unauthenticated",
            BadRequest(_) => "bad_request",
            UnknownAction => "unknown_action",
            UnknownChallenge => "unknown_challenge",
            ChallengeWrongAccount => "challenge_wrong_account",
            ChallengeUsed => "challenge_used",
            ChallengeExpired => "challenge_expired",
            ActionMismatch => "action_mismatch",
            WrongRelyingParty => "wrong_relying_party",
            WrongEligibilitySource => "wrong_eligibility_source",
            PolicyMismatch => "policy_mismatch",
            PolicyConfigMismatch => "policy_config_mismatch",
            StreakBelowTier => "streak_below_tier",
            StatementNotApproved => "statement_not_approved",
            RootNotFound => "root_not_found",
            RootChanged => "root_changed",
            RootRevoked => "root_revoked",
            RootExpired => "root_expired",
            RootNotFinal => "root_not_final",
            ProvenanceTooLow => "provenance_too_low",
            PublicInputsMismatch => "public_inputs_mismatch",
            ProofMalformed => "proof_malformed",
            ProofInvalid => "proof_invalid",
            Internal(_) => "internal",
        }
    }

    pub fn status(&self) -> StatusCode {
        use VerifyError::*;
        match self {
            Unauthenticated => StatusCode::UNAUTHORIZED,
            BadRequest(_) | ProofMalformed | PublicInputsMismatch => StatusCode::BAD_REQUEST,
            UnknownAction | UnknownChallenge => StatusCode::NOT_FOUND,
            ChallengeWrongAccount | ActionMismatch => StatusCode::FORBIDDEN,
            ChallengeUsed | RootChanged | RootRevoked | RootNotFinal => StatusCode::CONFLICT,
            ChallengeExpired | RootExpired => StatusCode::GONE,
            WrongRelyingParty | WrongEligibilitySource | PolicyMismatch | PolicyConfigMismatch
            | StreakBelowTier | StatementNotApproved | ProvenanceTooLow | ProofInvalid => {
                StatusCode::UNPROCESSABLE_ENTITY
            }
            RootNotFound => StatusCode::SERVICE_UNAVAILABLE,
            Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    pub(crate) fn internal(e: impl std::fmt::Display) -> Self {
        VerifyError::Internal(e.to_string())
    }
}
