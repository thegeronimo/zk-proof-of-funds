//! The low-memory profile reaches the process environment, which is where SP1
//! reads its worker counts and shard limits from. One test only: it changes
//! the environment of its own test process.

use zk_pof_agent::prover_settings::{apply_from_env, ProverProfile, PROFILE_ENV};

#[test]
fn low_memory_profile_sets_the_sp1_variables() {
    std::env::set_var(PROFILE_ENV, "low-memory");
    // An operator's own value must survive.
    std::env::set_var("HEIGHT_THRESHOLD", "2097152");

    apply_from_env();

    for (name, value) in ProverProfile::LowMemory.settings() {
        let expected = if *name == "HEIGHT_THRESHOLD" { "2097152" } else { *value };
        assert_eq!(std::env::var(name).as_deref(), Ok(expected), "{name}");
    }
}
