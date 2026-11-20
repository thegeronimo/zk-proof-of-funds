//! Memory settings for the SP1 CPU prover.
//!
//! SP1's defaults assume a large server: on a 32 GB laptop a list proof for 61
//! addresses claims about 26 GB in its first minute and a 350-address one does
//! not finish. Setting `ZKPOF_PROVER_PROFILE=low-memory` switches every prover
//! this crate builds to one worker per stage and quarter-size shards, which
//! holds memory between 10 and 19 GB at the cost of running one shard at a
//! time. Measurements are in `docs/PERFORMANCE.md`.
//!
//! SP1 reads its worker counts from the environment only, so the profile is
//! applied by setting those variables before the first prover is built. A
//! variable the operator has already set is left alone, so any single value can
//! still be overridden by hand.

use std::sync::Once;

use sp1_sdk::blocking::{CpuProver, ProverClient};
use tracing::{info, warn};

/// Environment variable that selects the profile.
pub const PROFILE_ENV: &str = "ZKPOF_PROVER_PROFILE";

/// Which set of SP1 settings the agent's provers run with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProverProfile {
    /// SP1's own defaults. Fastest where memory is plentiful.
    Default,
    /// One worker per stage and small shards. Fits a 32 GB machine.
    LowMemory,
}

impl ProverProfile {
    /// Parse a profile name. `None` for a name this crate does not know.
    pub fn parse(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "" | "default" => Some(Self::Default),
            "low-memory" | "low_memory" | "lowmemory" => Some(Self::LowMemory),
            _ => None,
        }
    }

    /// The profile named by [`PROFILE_ENV`]; the default when it is unset.
    /// An unknown name is reported and treated as the default rather than
    /// guessed at.
    pub fn from_env() -> Self {
        match std::env::var(PROFILE_ENV) {
            Err(_) => Self::Default,
            Ok(name) => Self::parse(&name).unwrap_or_else(|| {
                warn!(value = %name, "Unknown {PROFILE_ENV}; using SP1 defaults (known: default, low-memory)");
                Self::Default
            }),
        }
    }

    /// The SP1 environment variables this profile sets.
    pub fn settings(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Self::Default => &[],
            Self::LowMemory => LOW_MEMORY,
        }
    }
}

/// The measured low-memory settings. Shard limits are a quarter of SP1's
/// defaults (2^26 trace elements, 2^20 rows); halving them again doubled the
/// time without lowering memory. The reduce and compose arities are
/// deliberately not touched.
const LOW_MEMORY: &[(&str, &str)] = &[
    ("ELEMENT_THRESHOLD", "67108864"),
    ("HEIGHT_THRESHOLD", "1048576"),
    ("TRACE_CHUNK_SLOTS", "2"),
    ("SP1_WORKER_NUM_CORE_WORKERS", "1"),
    ("SP1_WORKER_CORE_BUFFER_SIZE", "1"),
    ("SP1_WORKER_NUM_SPLICING_WORKERS", "1"),
    ("SP1_WORKER_SPLICING_BUFFER_SIZE", "1"),
    ("SP1_WORKER_NUM_RECURSION_PROVER_WORKERS", "1"),
    ("SP1_WORKER_RECURSION_PROVER_BUFFER_SIZE", "1"),
    ("SP1_WORKER_NUM_RECURSION_EXECUTOR_WORKERS", "1"),
    ("SP1_WORKER_RECURSION_EXECUTOR_BUFFER_SIZE", "1"),
    ("SP1_WORKER_NUM_PREPARE_REDUCE_WORKERS", "1"),
    ("SP1_WORKER_PREPARE_REDUCE_BUFFER_SIZE", "1"),
    ("SP1_WORKER_NUM_DEFERRED_WORKERS", "1"),
    ("SP1_WORKER_DEFERRED_BUFFER_SIZE", "1"),
    ("SP1_WORKER_NUM_SETUP_WORKERS", "1"),
    ("SP1_WORKER_SETUP_BUFFER_SIZE", "1"),
];

/// The settings of `profile` that `is_set` does not already report as set.
fn missing_settings(
    profile: ProverProfile,
    is_set: impl Fn(&str) -> bool,
) -> Vec<(&'static str, &'static str)> {
    profile.settings().iter().copied().filter(|(name, _)| !is_set(name)).collect()
}

static APPLY: Once = Once::new();

/// Apply the profile from the environment. Runs once per process; later calls
/// do nothing. Call it at the top of `main` in a long-running binary so the
/// variables are in place before any other thread starts; [`cpu_prover`] also
/// calls it as a backstop.
pub fn apply_from_env() {
    APPLY.call_once(|| {
        let profile = ProverProfile::from_env();
        let to_set = missing_settings(profile, |name| std::env::var_os(name).is_some());
        for (name, value) in &to_set {
            std::env::set_var(name, value);
        }
        if profile != ProverProfile::Default {
            info!(
                ?profile,
                applied = to_set.len(),
                kept_from_environment = profile.settings().len() - to_set.len(),
                "SP1 prover profile applied"
            );
        }
    });
}

/// Build the SP1 CPU prover with the selected profile in effect. Every prover
/// in this crate is built here so the profile cannot be bypassed.
pub fn cpu_prover() -> CpuProver {
    apply_from_env();
    ProverClient::builder().cpu().build()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_known_names() {
        assert_eq!(ProverProfile::parse("default"), Some(ProverProfile::Default));
        assert_eq!(ProverProfile::parse(""), Some(ProverProfile::Default));
        assert_eq!(ProverProfile::parse("low-memory"), Some(ProverProfile::LowMemory));
        assert_eq!(ProverProfile::parse(" Low_Memory "), Some(ProverProfile::LowMemory));
        assert_eq!(ProverProfile::parse("tiny"), None);
    }

    #[test]
    fn default_profile_sets_nothing() {
        assert!(missing_settings(ProverProfile::Default, |_| false).is_empty());
    }

    #[test]
    fn low_memory_uses_one_worker_and_quarter_shards() {
        let set = missing_settings(ProverProfile::LowMemory, |_| false);
        let get = |name: &str| set.iter().find(|(n, _)| *n == name).map(|(_, v)| *v);
        assert_eq!(get("ELEMENT_THRESHOLD"), Some("67108864"));
        assert_eq!(get("HEIGHT_THRESHOLD"), Some("1048576"));
        for (name, value) in &set {
            if name.starts_with("SP1_WORKER_") {
                assert_eq!(*value, "1", "{name}");
            }
        }
        assert!(set.iter().all(|(n, _)| !n.contains("ARITY")));
    }

    #[test]
    fn operator_values_win() {
        let set = missing_settings(ProverProfile::LowMemory, |name| name == "ELEMENT_THRESHOLD");
        assert!(set.iter().all(|(n, _)| *n != "ELEMENT_THRESHOLD"));
        assert_eq!(set.len(), LOW_MEMORY.len() - 1);
    }
}
