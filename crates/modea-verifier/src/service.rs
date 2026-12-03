//! Request issuance and proof verification.

use crate::config::{ApprovedStatements, Config, TierConfig, ToolchainIdentity, PROOF_SYSTEM};
use crate::error::VerifyError;
use crate::roots::{RootRecord, RootSource};
use crate::store::{Grant, Store, StoredRequirement, OUTCOME_GRANTED};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::sync::{Arc, RwLock};
use zk_pof_modea_core::mode_a::{ProofRequest, REQUEST_SCHEMA_VERSION, STATEMENT_VERSION};
use zk_pof_modea_toolchain::{Toolchain, ZK_PROOF_LEN};

/// Source of "now" (Unix seconds). Injected so tests control time.
pub trait Clock: Send + Sync {
    fn now_unix(&self) -> u64;
}

pub struct SystemClock;

impl Clock for SystemClock {
    fn now_unix(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }
}

/// The 32-byte `account` field for an authenticated account id.
pub fn account_field(account_id: &str) -> [u8; 32] {
    Sha256::digest(account_id.as_bytes()).into()
}

/// A freshly issued request.
#[derive(Debug, Clone)]
pub struct IssuedRequest {
    pub request: ProofRequest,
    pub statement_version: u32,
}

/// A proof submission. `Debug` shows lengths only, never proof bytes.
#[derive(Clone)]
pub struct Submission {
    pub challenge: [u8; 32],
    pub proof: Vec<u8>,
    /// Optional echo of the public inputs; must equal the recomputed encoding.
    pub public_inputs: Option<Vec<u8>>,
    /// Optional action the caller is claiming; must equal the stored request's.
    pub action: Option<String>,
}

impl std::fmt::Debug for Submission {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Submission")
            .field("proof_len", &self.proof.len())
            .field("public_inputs_len", &self.public_inputs.as_ref().map(Vec::len))
            .field("action", &self.action)
            .finish_non_exhaustive()
    }
}

/// A grant as shown to its account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantView {
    pub grant: Grant,
    pub expired: bool,
}

pub struct Verifier {
    pub(crate) cfg: Config,
    approved: ApprovedStatements,
    pub(crate) identity: ToolchainIdentity,
    toolchain: Toolchain,
    pub(crate) roots: Arc<dyn RootSource>,
    pub(crate) store: Store,
    pub(crate) clock: Arc<dyn Clock>,
    /// Requirements staff created at run time (`src/staff.rs`), mirrored
    /// from the database. The config file's tiers are never in here.
    pub(crate) added: RwLock<Vec<StoredRequirement>>,
}

impl Verifier {
    /// Refuses to start unless the linked toolchain's verification key and
    /// Barretenberg version are the approved ones for the statement version
    /// this build issues requests for.
    pub fn new(
        cfg: Config,
        toolchain: Toolchain,
        roots: Arc<dyn RootSource>,
        store: Store,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, VerifyError> {
        cfg.validate().map_err(VerifyError::internal)?;
        let approved = cfg.approved();
        let identity = ToolchainIdentity::linked();
        identity.check_approved(&approved, STATEMENT_VERSION)?;
        // A stored requirement whose action the config file now also defines
        // is ignored: the config file wins.
        let added = store.requirements()?.into_iter().filter(|r| cfg.tier(&r.tier.action).is_none()).collect();
        Ok(Self { cfg, approved, identity, toolchain, roots, store, clock, added: RwLock::new(added) })
    }

    /// The tier for an action: from the config file, else one staff created.
    pub(crate) fn tier(&self, action: &str) -> Option<TierConfig> {
        self.cfg.tier(action).cloned().or_else(|| {
            self.added.read().unwrap().iter().find(|r| r.tier.action == action).map(|r| r.tier.clone())
        })
    }

    pub fn config(&self) -> &Config {
        &self.cfg
    }

    /// Every check `SolventSetOracle.verifyMembership` makes on a root entry,
    /// plus the tier's own pins. Used at issuance and again at verification.
    pub(crate) fn check_root(&self, tier: &TierConfig, rec: &RootRecord, epoch: u64) -> Result<(), VerifyError> {
        if rec.chain_id != self.cfg.chain_id || rec.oracle != self.cfg.oracle {
            return Err(VerifyError::WrongEligibilitySource);
        }
        if rec.policy_id != tier.policy_id || rec.epoch != epoch {
            return Err(VerifyError::PolicyMismatch);
        }
        if rec.revoked {
            return Err(VerifyError::RootRevoked);
        }
        if !rec.finalized {
            return Err(VerifyError::RootNotFinal);
        }
        // `validUntil` is a block number: `block.number > entry.validUntil`.
        let head = self.roots.head_block().map_err(VerifyError::internal)?;
        if head > rec.valid_until {
            return Err(VerifyError::RootExpired);
        }
        if rec.policy_config_hash != tier.policy_config_hash {
            return Err(VerifyError::PolicyConfigMismatch);
        }
        if rec.provenance < tier.min_provenance {
            return Err(VerifyError::ProvenanceTooLow);
        }
        Ok(())
    }

    /// Issue a one-time proof request to an authenticated account.
    pub fn issue_request(&self, account_id: &str, action: &str) -> Result<IssuedRequest, VerifyError> {
        let result = self.issue_inner(account_id, action);
        // A refusal here leaves no challenge, so keep it for the staff log:
        // which account reference, which requirement, why and when. Only for
        // a requirement that exists, so the action is never caller-chosen
        // text. A failure to record never changes the outcome.
        if let Err(e) = &result {
            if !matches!(e, VerifyError::Unauthenticated | VerifyError::UnknownAction) {
                if let Err(e2) =
                    self.store.record_turned_away(&account_field(account_id), action, e.code(), self.clock.now_unix())
                {
                    tracing::error!(detail = ?e2, "could not record the refused request");
                }
            }
        }
        result
    }

    fn issue_inner(&self, account_id: &str, action: &str) -> Result<IssuedRequest, VerifyError> {
        if account_id.is_empty() {
            return Err(VerifyError::Unauthenticated);
        }
        let tier = &self.tier(action).ok_or(VerifyError::UnknownAction)?;
        let rec = self
            .roots
            .latest(&tier.policy_id)
            .map_err(VerifyError::internal)?
            .ok_or(VerifyError::RootNotFound)?;
        self.check_root(tier, &rec, rec.epoch)?;

        let mut challenge = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut challenge);
        let now = self.clock.now_unix();
        let request = ProofRequest {
            schema_version: REQUEST_SCHEMA_VERSION,
            chain_id: self.cfg.chain_id,
            oracle: self.cfg.oracle,
            relying_party: self.cfg.relying_party.clone(),
            account: account_field(account_id),
            action: tier.action.clone(),
            policy_id: tier.policy_id,
            epoch: rec.epoch,
            solvent_set_root: rec.root,
            min_streak: tier.min_streak,
            challenge,
            expiry: now.saturating_add(self.cfg.request_ttl_secs),
        };
        self.store.insert_request(&request, STATEMENT_VERSION, now)?;
        tracing::info!(action = %tier.action, epoch = rec.epoch, "issued proof request");
        Ok(IssuedRequest { request, statement_version: STATEMENT_VERSION })
    }

    /// Verify a submission and, on success, record the grant.
    ///
    /// Blocking: runs the Barretenberg verifier as a subprocess. Cheap checks
    /// run first; the challenge is consumed only after the proof verified.
    pub fn submit_proof(&self, account_id: &str, sub: &Submission) -> Result<Grant, VerifyError> {
        let result = self.submit_inner(account_id, sub);
        match &result {
            Ok(g) => tracing::info!(action = %g.action, grant_id = g.id, "tier granted"),
            Err(VerifyError::Internal(detail)) => tracing::error!(%detail, "proof submission failed internally"),
            Err(e) => tracing::info!(code = e.code(), proof_len = sub.proof.len(), "proof submission rejected"),
        }
        // Keep the outcome for the staff log: which challenge, which account
        // reference, the outcome code and the time. Nothing from the proof.
        // A failure to record never changes the outcome.
        if !account_id.is_empty() {
            let outcome = result.as_ref().map_or_else(|e| e.code(), |_| OUTCOME_GRANTED);
            if let Err(e) =
                self.store.record_attempt(&sub.challenge, &account_field(account_id), outcome, self.clock.now_unix())
            {
                tracing::error!(detail = ?e, "could not record the submission outcome");
            }
        }
        result
    }

    fn submit_inner(&self, account_id: &str, sub: &Submission) -> Result<Grant, VerifyError> {
        if account_id.is_empty() {
            return Err(VerifyError::Unauthenticated);
        }
        let account = account_field(account_id);
        let now = self.clock.now_unix();

        // Challenge: exists, issued to this account, unused, unexpired.
        let stored = self.store.request(&sub.challenge)?.ok_or(VerifyError::UnknownChallenge)?;
        let req = &stored.request;
        if stored.account != hex::encode(account) || req.account != account {
            return Err(VerifyError::ChallengeWrongAccount);
        }
        if req.challenge != sub.challenge {
            return Err(VerifyError::Internal("stored request does not carry its own challenge".into()));
        }
        if stored.used {
            return Err(VerifyError::ChallengeUsed);
        }
        if now > req.expiry {
            return Err(VerifyError::ChallengeExpired);
        }

        // Proof system, statement version, public-input schema, verification key.
        self.identity.check_approved(&self.approved, stored.statement_version)?;
        if req.schema_version != self.identity.request_schema_version {
            return Err(VerifyError::StatementNotApproved);
        }

        // Authorisation: relying party, action, tier.
        if req.relying_party != self.cfg.relying_party {
            return Err(VerifyError::WrongRelyingParty);
        }
        if sub.action.as_deref().is_some_and(|a| a != req.action) {
            return Err(VerifyError::ActionMismatch);
        }
        let tier = &self.tier(&req.action).ok_or(VerifyError::UnknownAction)?;

        // Eligibility source and policy.
        if req.chain_id != self.cfg.chain_id || req.oracle != self.cfg.oracle {
            return Err(VerifyError::WrongEligibilitySource);
        }
        if req.policy_id != tier.policy_id {
            return Err(VerifyError::PolicyMismatch);
        }
        if req.min_streak < tier.min_streak {
            return Err(VerifyError::StreakBelowTier);
        }

        // Root: re-read now; issuance-time state is not trusted.
        let rec = self
            .roots
            .entry(&req.policy_id, req.epoch)
            .map_err(VerifyError::internal)?
            .ok_or(VerifyError::RootNotFound)?;
        self.check_root(tier, &rec, req.epoch)?;
        if rec.root != req.solvent_set_root {
            return Err(VerifyError::RootChanged);
        }

        // Public inputs are recomputed from the stored request; the prover
        // never chooses them.
        let publics = req.public_inputs();
        if let Some(supplied) = &sub.public_inputs {
            if supplied.as_slice() != publics.encode().as_slice() {
                return Err(VerifyError::PublicInputsMismatch);
            }
        }

        // The proof itself.
        if sub.proof.len() != ZK_PROOF_LEN {
            return Err(VerifyError::ProofMalformed);
        }
        let ok = self
            .toolchain
            .verify_mode_a(&sub.proof, &publics)
            .map_err(|e| VerifyError::Internal(format!("{PROOF_SYSTEM} verifier failed to run: {e:#}")))?;
        if !ok {
            return Err(VerifyError::ProofInvalid);
        }

        // Consume the challenge and grant, atomically.
        self.store.consume_and_grant(
            &sub.challenge,
            &account,
            &tier.action,
            &tier.policy_id,
            req.epoch,
            now,
            tier.grant_ttl_secs,
        )
    }

    /// The caller's grants. Expired ones are reported as expired, not removed.
    pub fn grants(&self, account_id: &str) -> Result<Vec<GrantView>, VerifyError> {
        if account_id.is_empty() {
            return Err(VerifyError::Unauthenticated);
        }
        let now = self.clock.now_unix();
        Ok(self
            .store
            .grants(&account_field(account_id))?
            .into_iter()
            .map(|grant| GrantView { expired: now >= grant.expires_at, grant })
            .collect())
    }
}
