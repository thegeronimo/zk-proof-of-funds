//! Service configuration and the approved-statement table.

use crate::error::VerifyError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use zk_pof_modea_core::mode_a::{PUBLIC_INPUTS_LEN, REQUEST_SCHEMA_VERSION, STATEMENT_VERSION};

/// `0x`-prefixed hex for fixed-size byte arrays.
pub(crate) mod hexbytes {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer, const N: usize>(v: &[u8; N], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&format!("0x{}", hex::encode(v)))
    }
    pub fn deserialize<'de, D: Deserializer<'de>, const N: usize>(d: D) -> Result<[u8; N], D::Error> {
        let s = String::deserialize(d)?;
        super::parse_hex_array(&s).map_err(serde::de::Error::custom)
    }
}

pub(crate) fn parse_hex(s: &str) -> Result<Vec<u8>, String> {
    let body = s.strip_prefix("0x").ok_or("hex value must start with 0x")?;
    hex::decode(body).map_err(|_| "invalid hex".to_string())
}

pub(crate) fn parse_hex_array<const N: usize>(s: &str) -> Result<[u8; N], String> {
    parse_hex(s)?.try_into().map_err(|_| format!("expected {N} bytes"))
}

/// Mirrors `SolventSetOracle.Provenance`; the order is the trust order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Provenance {
    OperatorAsserted = 0,
    BalancesProven = 1,
    RangeScanProven = 2,
}

/// What one action (tier) requires.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TierConfig {
    /// e.g. `card-tier:gold`. Unique per config.
    pub action: String,
    #[serde(with = "hexbytes")]
    pub policy_id: [u8; 32],
    /// The policy semantics this tier was approved against.
    #[serde(with = "hexbytes")]
    pub policy_config_hash: [u8; 32],
    pub min_streak: u32,
    pub min_provenance: Provenance,
    /// Lifetime of a grant, independent of the proof and root lifetimes.
    pub grant_ttl_secs: u64,
}

/// The only proof system this service accepts.
pub const PROOF_SYSTEM: &str = "ultra_honk_zk";

/// What is approved for one statement version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovedStatement {
    pub proof_system: String,
    pub bb_version: String,
    /// SHA-256 of the verification key, lowercase hex without `0x`.
    pub vk_sha256: String,
    pub request_schema_version: u32,
    pub public_inputs_len: usize,
}

/// Statement version → what is approved for it.
pub type ApprovedStatements = BTreeMap<u32, ApprovedStatement>;

/// The approved table compiled into this crate. These are literals on purpose:
/// they are an independent pin, compared at startup and on every proof with
/// what the linked toolchain crate actually embeds. A circuit or Barretenberg
/// change must be approved by editing this table (or the config override).
pub fn builtin_approved_statements() -> ApprovedStatements {
    BTreeMap::from([(
        1,
        ApprovedStatement {
            proof_system: PROOF_SYSTEM.into(),
            bb_version: "3.0.0-nightly.20251104".into(),
            vk_sha256: "5bfa6fcfe8f6fac6ca7751c82b64c28bebc7a89c72a990b720632ec6a43eb7cb".into(),
            request_schema_version: 1,
            public_inputs_len: 160,
        },
    )])
}

/// What the linked toolchain can actually verify.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolchainIdentity {
    pub statement_version: u32,
    pub proof_system: String,
    pub bb_version: String,
    pub vk_sha256: String,
    pub request_schema_version: u32,
    pub public_inputs_len: usize,
}

impl ToolchainIdentity {
    pub fn linked() -> Self {
        Self {
            statement_version: STATEMENT_VERSION,
            proof_system: PROOF_SYSTEM.into(),
            bb_version: zk_pof_modea_toolchain::pinned_bb_version().into(),
            vk_sha256: zk_pof_modea_toolchain::embedded_vk_sha256(),
            request_schema_version: REQUEST_SCHEMA_VERSION,
            public_inputs_len: PUBLIC_INPUTS_LEN,
        }
    }

    /// `Ok` iff `version` is approved and is exactly what this toolchain verifies.
    pub fn check_approved(&self, approved: &ApprovedStatements, version: u32) -> Result<(), VerifyError> {
        let a = approved.get(&version).ok_or(VerifyError::StatementNotApproved)?;
        let ok = version == self.statement_version
            && a.proof_system == PROOF_SYSTEM
            && a.proof_system == self.proof_system
            && a.bb_version == self.bb_version
            && a.vk_sha256.eq_ignore_ascii_case(&self.vk_sha256)
            && a.request_schema_version == self.request_schema_version
            && a.public_inputs_len == self.public_inputs_len;
        if ok { Ok(()) } else { Err(VerifyError::StatementNotApproved) }
    }
}

/// Which kind of list source the binary wires up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListSource {
    /// A JSON file standing in for a read of `SolventSetOracle`.
    #[default]
    StaticFile,
    /// A log signed by the publisher (`zk_pof_modea_core::signed_log`).
    SignedLog,
}

fn default_log_cache_secs() -> u64 {
    2
}

/// The JSON config file of the binary; the library uses the non-I/O fields.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Relying-party identifier placed in every request, e.g. `bank.example`.
    pub relying_party: String,
    /// Chain the `SolventSetOracle` lives on.
    pub chain_id: u64,
    /// The `SolventSetOracle` deployment roots must come from.
    #[serde(with = "hexbytes")]
    pub oracle: [u8; 20],
    pub sqlite_path: String,
    pub bind: String,
    /// Where lists come from. Default: the static file (contract version).
    #[serde(default)]
    pub list_source: ListSource,
    /// `list_source = static_file`: the roots JSON file.
    #[serde(default)]
    pub roots_file: String,
    /// `list_source = signed_log`: the publisher's log file. `oracle` is
    /// then the address of the publisher's key, not a contract.
    #[serde(default)]
    pub log_file: String,
    /// `list_source = signed_log`: the publisher's log at a web address,
    /// instead of `log_file`. Exactly one of the two is set.
    #[serde(default)]
    pub log_url: String,
    /// How long one download of `log_url` is reused, in seconds. This is the
    /// longest a withdrawal can go unnoticed. Default 2; 0 downloads every time.
    #[serde(default = "default_log_cache_secs")]
    pub log_cache_secs: u64,
    /// Lifetime of an issued challenge.
    pub request_ttl_secs: u64,
    pub tiers: Vec<TierConfig>,
    /// Overrides the compiled-in approved table when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_statements: Option<ApprovedStatements>,
}

impl Config {
    pub fn from_json_file(path: &std::path::Path) -> anyhow::Result<Self> {
        use anyhow::Context;
        let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let cfg: Self = serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(!self.relying_party.is_empty(), "relying_party is empty");
        anyhow::ensure!(self.request_ttl_secs > 0, "request_ttl_secs must be positive");
        // No tiers is allowed: staff can add requirements while it runs.
        let mut seen = std::collections::BTreeSet::new();
        for t in &self.tiers {
            anyhow::ensure!(!t.action.is_empty(), "tier with empty action");
            anyhow::ensure!(seen.insert(&t.action), "duplicate tier action `{}`", t.action);
            anyhow::ensure!(t.grant_ttl_secs > 0, "tier `{}`: grant_ttl_secs must be positive", t.action);
        }
        Ok(())
    }

    pub fn tier(&self, action: &str) -> Option<&TierConfig> {
        self.tiers.iter().find(|t| t.action == action)
    }

    pub fn approved(&self) -> ApprovedStatements {
        self.approved_statements.clone().unwrap_or_else(builtin_approved_statements)
    }
}
