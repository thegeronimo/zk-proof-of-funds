//! Pinned `nargo` + Barretenberg (`bb`) invocation for the Mode A circuit.
//!
//! Both tools are run as subprocesses. Two rules are enforced here so no
//! caller can get them wrong:
//!
//! * **The binaries are version-checked.** `bb` is also the name of the
//!   Babashka interpreter, which is commonly ahead of Barretenberg on `PATH`;
//!   the version string is compared with `circuits/membership/toolchain.env`
//!   before anything runs.
//! * **Zero-knowledge is never disabled.** This Barretenberg proves the ZK
//!   flavour of UltraHonk unless `--disable_zk` is passed; this module never
//!   passes it, and [`ZK_PROOF_LEN`] lets callers reject a proof of any other
//!   size.

use anyhow::{bail, ensure, Context, Result};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Contents of `circuits/membership/toolchain.env` at build time.
pub const TOOLCHAIN_ENV: &str = include_str!("../../../circuits/membership/toolchain.env");

/// Compiled-circuit file name inside `<circuit>/target/`.
pub const CIRCUIT_NAME: &str = "zkpof_membership";

/// Byte length of a ZK UltraHonk proof for this circuit under the pinned
/// `bb`. The non-ZK flavour is shorter, so a length check distinguishes them.
pub const ZK_PROOF_LEN: usize = 16_256;

fn pinned(key: &str) -> &'static str {
    TOOLCHAIN_ENV
        .lines()
        .find_map(|l| l.strip_prefix(key).and_then(|r| r.strip_prefix('=')))
        .unwrap_or_else(|| panic!("toolchain.env has no `{key}`"))
        .trim()
}

pub fn pinned_nargo_version() -> &'static str {
    pinned("nargo")
}

pub fn pinned_bb_version() -> &'static str {
    pinned("bb")
}

/// Located and version-checked tools.
#[derive(Debug, Clone)]
pub struct Toolchain {
    pub nargo: PathBuf,
    pub bb: PathBuf,
}

fn home() -> PathBuf {
    PathBuf::from(std::env::var_os("HOME").unwrap_or_default())
}

fn output_text(cmd: &mut Command) -> Result<String> {
    let out = cmd
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("failed to run {:?}", cmd.get_program()))?;
    Ok(format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    ))
}

impl Toolchain {
    /// `ZKPOF_NARGO` / `ZKPOF_BB` if set, else the installers' default
    /// locations (`~/.nargo/bin/nargo`, `~/.bb/bb`). `PATH` is deliberately
    /// not searched for `bb`.
    pub fn locate() -> Result<Self> {
        let nargo = std::env::var_os("ZKPOF_NARGO")
            .map(PathBuf::from)
            .unwrap_or_else(|| home().join(".nargo/bin/nargo"));
        let bb = std::env::var_os("ZKPOF_BB")
            .map(PathBuf::from)
            .unwrap_or_else(|| home().join(".bb/bb"));
        let tc = Self { nargo, bb };
        tc.check_versions()?;
        Ok(tc)
    }

    /// Locate only Barretenberg. A verifier never compiles or solves a
    /// circuit, so it must not need `nargo` installed; calling a
    /// witness-generating method on the result fails when it tries to run it.
    pub fn locate_verifier() -> Result<Self> {
        let bb = std::env::var_os("ZKPOF_BB")
            .map(PathBuf::from)
            .unwrap_or_else(|| home().join(".bb/bb"));
        let tc = Self { nargo: PathBuf::from("nargo-not-available-in-verifier"), bb };
        tc.check_bb_version()?;
        Ok(tc)
    }

    pub fn check_bb_version(&self) -> Result<()> {
        let b = output_text(Command::new(&self.bb).arg("--version"))?;
        ensure!(
            b.trim() == pinned_bb_version(),
            "{} is not Barretenberg {} (set ZKPOF_BB). It reported: {}",
            self.bb.display(),
            pinned_bb_version(),
            b.lines().next().unwrap_or("")
        );
        Ok(())
    }

    pub fn check_versions(&self) -> Result<()> {
        let n = output_text(Command::new(&self.nargo).arg("--version"))?;
        let want = format!("nargo version = {}", pinned_nargo_version());
        ensure!(
            n.lines().any(|l| l.trim() == want),
            "{} is not nargo {} (set ZKPOF_NARGO). It reported: {}",
            self.nargo.display(),
            pinned_nargo_version(),
            n.lines().next().unwrap_or("")
        );
        self.check_bb_version()?;
        Ok(())
    }

    /// Compile the circuit; returns the path of the ACIR JSON.
    pub fn compile(&self, circuit_dir: &Path) -> Result<PathBuf> {
        let out = output_text(Command::new(&self.nargo).arg("compile").current_dir(circuit_dir))?;
        let json = circuit_dir.join("target").join(format!("{CIRCUIT_NAME}.json"));
        ensure!(json.exists(), "nargo compile failed: {out}");
        Ok(json)
    }

    /// Solve the witness for `<circuit_dir>/<name>.toml`.
    ///
    /// `Ok(Some(path))`: the circuit accepted and the witness is at `path`.
    /// `Ok(None)`: the circuit rejected the inputs (a constraint failed).
    /// `Err`: the tool itself failed.
    pub fn execute(&self, circuit_dir: &Path, name: &str) -> Result<Option<PathBuf>> {
        let out = Command::new(&self.nargo)
            .args(["execute", "--prover-name", name, name])
            .current_dir(circuit_dir)
            .stdin(Stdio::null())
            .output()
            .context("failed to run nargo execute")?;
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        if out.status.success() {
            let w = circuit_dir.join("target").join(format!("{name}.gz"));
            ensure!(w.exists(), "nargo reported success but wrote no witness: {text}");
            return Ok(Some(w));
        }
        // A constraint failure is an expected outcome; anything else is not.
        if text.contains("Failed to solve program")
            || text.contains("Failed constraint")
            || text.contains("Assertion failed")
            || text.contains("Cannot satisfy constraint")
        {
            return Ok(None);
        }
        bail!("nargo execute failed unexpectedly: {text}")
    }

    /// Write the verification key into `out_dir` (`vk`, `vk_hash`).
    pub fn write_vk(&self, circuit_json: &Path, out_dir: &Path) -> Result<PathBuf> {
        let out = output_text(
            Command::new(&self.bb)
                .args(["write_vk", "-b"])
                .arg(circuit_json)
                .arg("-o")
                .arg(out_dir),
        )?;
        let vk = out_dir.join("vk");
        ensure!(vk.exists(), "bb write_vk failed: {out}");
        Ok(vk)
    }

    /// Prove (ZK UltraHonk). Writes `proof` and `public_inputs` into `out_dir`.
    pub fn prove(&self, circuit_json: &Path, witness: &Path, vk: &Path, out_dir: &Path) -> Result<(Vec<u8>, Vec<u8>)> {
        let status = Command::new(&self.bb)
            .args(["prove", "-s", "ultra_honk", "-b"])
            .arg(circuit_json)
            .arg("-w")
            .arg(witness)
            .arg("-k")
            .arg(vk)
            .arg("-o")
            .arg(out_dir)
            .stdin(Stdio::null())
            .output()
            .context("failed to run bb prove")?;
        ensure!(
            status.status.success(),
            "bb prove failed: {}",
            String::from_utf8_lossy(&status.stderr)
        );
        let proof = std::fs::read(out_dir.join("proof")).context("bb wrote no proof")?;
        let publics = std::fs::read(out_dir.join("public_inputs")).context("bb wrote no public inputs")?;
        ensure!(
            proof.len() == ZK_PROOF_LEN,
            "proof is {} bytes, expected the {ZK_PROOF_LEN}-byte zero-knowledge flavour",
            proof.len()
        );
        Ok((proof, publics))
    }

    /// Verify a ZK UltraHonk proof. `Ok(false)` for an invalid proof.
    pub fn verify(&self, vk: &Path, proof: &Path, public_inputs: &Path) -> Result<bool> {
        let out = Command::new(&self.bb)
            .args(["verify", "-s", "ultra_honk", "-k"])
            .arg(vk)
            .arg("-p")
            .arg(proof)
            .arg("-i")
            .arg(public_inputs)
            .stdin(Stdio::null())
            .output()
            .context("failed to run bb verify")?;
        Ok(out.status.success())
    }

    /// Total gate count reported by `bb gates`.
    pub fn gates(&self, circuit_json: &Path) -> Result<u64> {
        let out = Command::new(&self.bb)
            .args(["gates", "-b"])
            .arg(circuit_json)
            .stdin(Stdio::null())
            .output()
            .context("failed to run bb gates")?;
        let v: serde_json::Value =
            serde_json::from_slice(&out.stdout).context("unexpected bb gates output")?;
        v["functions"][0]["circuit_size"]
            .as_u64()
            .context("bb gates output has no circuit_size")
    }
}

/// The repository's circuit directory, for tools run from a checkout.
pub fn default_circuit_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../circuits/membership")
}

// ─── Self-contained proving ──────────────────────────────────────────────────

/// The circuit package and its verification key, embedded at build time so a
/// prover binary carries exactly the circuit it was built with.
pub mod embedded {
    pub const NARGO_TOML: &str = include_str!("../../../circuits/membership/Nargo.toml");
    pub const MAIN_NR: &str = include_str!("../../../circuits/membership/src/main.nr");
    pub const HASHES_NR: &str = include_str!("../../../circuits/membership/src/hashes.nr");
    /// Verification key for the embedded circuit under the pinned `bb`.
    /// `tests/vk_reproducible.rs` fails if this drifts from the sources.
    pub const VK: &[u8] = include_bytes!("../../../circuits/membership/vk/vk");
}

/// SHA-256 of the embedded verification key, hex. This is what a verifier
/// pins for a statement version.
pub fn embedded_vk_sha256() -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(embedded::VK))
}

/// A private scratch directory that is removed on drop. Witness material
/// (public key, signature, Merkle path) only ever exists inside one of these.
pub struct ScratchDir {
    path: PathBuf,
}

impl ScratchDir {
    pub fn new(label: &str) -> Result<Self> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "zkpof-{label}-{}-{nanos}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir(&path).with_context(|| format!("creating {}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))?;
        }
        Ok(Self { path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// A proof and the public inputs it was made for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofArtifacts {
    pub proof: Vec<u8>,
    /// Exactly `ModeAPublicInputs::encode()` of the proven statement.
    pub public_inputs: Vec<u8>,
}

/// Per-stage wall-clock times of [`Toolchain::prove_mode_a`].
#[derive(Debug, Clone, Copy, Default)]
pub struct ProveTimings {
    pub witness: std::time::Duration,
    pub prove: std::time::Duration,
}

impl Toolchain {
    /// Stage the embedded circuit in a private scratch directory.
    fn stage_embedded(&self, scratch: &ScratchDir) -> Result<(PathBuf, PathBuf)> {
        let dir = scratch.path().join("circuit");
        std::fs::create_dir_all(dir.join("src"))?;
        std::fs::write(dir.join("Nargo.toml"), embedded::NARGO_TOML)?;
        std::fs::write(dir.join("src/main.nr"), embedded::MAIN_NR)?;
        std::fs::write(dir.join("src/hashes.nr"), embedded::HASHES_NR)?;
        let vk = scratch.path().join("vk");
        std::fs::write(&vk, embedded::VK)?;
        Ok((dir, vk))
    }

    /// Generate a zero-knowledge proof of the Mode A statement with the
    /// embedded circuit. All witness material stays inside a scratch
    /// directory that is deleted before this returns, whether or not proving
    /// succeeds. Fails if the circuit rejects the witness.
    pub fn prove_mode_a(
        &self,
        witness: &zk_pof_modea_core::mode_a::ModeAWitness,
        publics: &zk_pof_modea_core::mode_a::ModeAPublicInputs,
    ) -> Result<(ProofArtifacts, ProveTimings)> {
        let scratch = ScratchDir::new("prove")?;
        let (dir, vk) = self.stage_embedded(&scratch)?;
        std::fs::write(dir.join("Prover.toml"), witness.to_prover_toml(publics))?;

        let t0 = std::time::Instant::now();
        let Some(witness_gz) = self.execute(&dir, "Prover")? else {
            bail!("the circuit rejected this witness (signature, streak or Merkle path does not satisfy the statement)");
        };
        let t_witness = t0.elapsed();

        let json = dir.join("target").join(format!("{CIRCUIT_NAME}.json"));
        let out = scratch.path().join("out");
        std::fs::create_dir(&out)?;
        let t1 = std::time::Instant::now();
        let (proof, public_inputs) = self.prove(&json, &witness_gz, &vk, &out)?;
        let t_prove = t1.elapsed();

        ensure!(
            public_inputs == publics.encode(),
            "prover produced public inputs that differ from the requested statement"
        );
        Ok((
            ProofArtifacts { proof, public_inputs },
            ProveTimings { witness: t_witness, prove: t_prove },
        ))
    }

    /// Verify a proof against the embedded verification key.
    ///
    /// The verifier supplies `public_inputs` itself (recomputed from the
    /// request it issued), so a prover cannot choose them. Anything that is
    /// not exactly a zero-knowledge-flavour proof is rejected before `bb`
    /// runs.
    pub fn verify_mode_a(
        &self,
        proof: &[u8],
        publics: &zk_pof_modea_core::mode_a::ModeAPublicInputs,
    ) -> Result<bool> {
        if proof.len() != ZK_PROOF_LEN {
            return Ok(false);
        }
        let scratch = ScratchDir::new("verify")?;
        let vk = scratch.path().join("vk");
        let p = scratch.path().join("proof");
        let i = scratch.path().join("public_inputs");
        std::fs::write(&vk, embedded::VK)?;
        std::fs::write(&p, proof)?;
        std::fs::write(&i, publics.encode())?;
        self.verify(&vk, &p, &i)
    }
}
