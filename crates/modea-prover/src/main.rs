//! `zkpof-prove` — standalone desktop prover for Mode A membership proofs.
//!
//! ```text
//! zkpof-prove --request <file | - | zkpof://prove?r=…> --snapshot <file | URL>
//!             (--rpc-url <URL> | --accept-unverified-root)
//!             [--signature 0x… | --dev-key-file <file>]
//!             [--out <file>] [--cache-dir <dir>] [--expect-relying-party <name>]
//!             [--min-anonymity <n>] [--yes] [--timings]
//! ```
//!
//! Without `--signature` the typed data is shown and the signature is read
//! from standard input, so the wallet never has to talk to this program.
//! The proof bundle (and nothing else) is written to `--out` or stdout.

use anyhow::{bail, Context, Result};
use std::io::{Read, Write};
use std::path::PathBuf;
use zk_pof_modea_prover::{
    parse_request, run, Options, RootCheck, SignatureSource, DEFAULT_MIN_ANONYMITY,
};
use zk_pof_modea_toolchain::Toolchain;

fn value(args: &[String], flag: &str) -> Option<String> {
    args.iter().position(|a| a == flag).and_then(|i| args.get(i + 1).cloned())
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "--help" || a == "-h") {
        eprintln!(
            "zkpof-prove --request <file|-|zkpof://…> --snapshot <file|URL> (--rpc-url <URL> | --accept-unverified-root)\n\
             \x20           [--signature 0x…] [--out <file>] [--cache-dir <dir>]\n\
             \x20           [--expect-relying-party <name>] [--min-anonymity <n>] [--yes] [--timings]\n\
             Development only: --dev-key-file <file>"
        );
        return Ok(());
    }
    let has = |f: &str| args.iter().any(|a| a == f);

    let request_arg = value(&args, "--request").context("--request is required")?;
    let request_text = if request_arg == "-" {
        let mut s = String::new();
        std::io::stdin().read_to_string(&mut s)?;
        s
    } else if request_arg.starts_with("zkpof://") {
        request_arg
    } else {
        std::fs::read_to_string(&request_arg).with_context(|| format!("reading {request_arg}"))?
    };
    let request = parse_request(&request_text)?;

    let signature = if let Some(sig) = value(&args, "--signature") {
        let bytes = hex::decode(sig.trim_start_matches("0x")).context("--signature is not hex")?;
        SignatureSource::Provided(bytes.try_into().map_err(|_| anyhow::anyhow!("--signature must be 65 bytes"))?)
    } else if let Some(path) = value(&args, "--dev-key-file") {
        let text = std::fs::read_to_string(&path).with_context(|| format!("reading {path}"))?;
        let bytes = hex::decode(text.trim().trim_start_matches("0x")).context("dev key is not hex")?;
        SignatureSource::DevKey(bytes.try_into().map_err(|_| anyhow::anyhow!("dev key must be 32 bytes"))?)
    } else {
        if value(&args, "--request").as_deref() == Some("-") {
            bail!("--request - (stdin) cannot be combined with an interactive signature; pass --signature");
        }
        SignatureSource::Prompt
    };

    let root_check = match (value(&args, "--rpc-url"), has("--accept-unverified-root")) {
        (Some(url), _) => RootCheck::Rpc(url),
        (None, true) => RootCheck::AcceptUnverified,
        (None, false) => bail!(
            "pass --rpc-url <your own RPC endpoint> so the set root can be checked against the chain,\n\
             or --accept-unverified-root to proceed without that protection"
        ),
    };

    let cache_dir = value(&args, "--cache-dir").map(PathBuf::from).unwrap_or_else(|| {
        PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".cache/zkpof/snapshots")
    });
    let opts = Options {
        request,
        snapshot: value(&args, "--snapshot").context("--snapshot is required")?,
        signature,
        root_check,
        cache_dir,
        expected_relying_party: value(&args, "--expect-relying-party"),
        min_anonymity: value(&args, "--min-anonymity")
            .map(|s| s.parse())
            .transpose()
            .context("--min-anonymity must be a number")?
            .unwrap_or(DEFAULT_MIN_ANONYMITY),
        assume_yes: has("--yes"),
    };

    let tc = Toolchain::locate()?;
    let stdin = std::io::stdin();
    let mut input = stdin.lock();
    let mut log = std::io::stderr();
    let (bundle, timings) = run(&opts, &tc, &mut input, &mut log)?;

    let json = serde_json::to_string_pretty(&bundle)? + "\n";
    match value(&args, "--out") {
        Some(path) => {
            std::fs::write(&path, json).with_context(|| format!("writing {path}"))?;
            eprintln!("Proof written to {path}. Send that file to the relying party.");
        }
        None => std::io::stdout().write_all(json.as_bytes())?,
    }
    if has("--timings") {
        let ms = |d: std::time::Duration| (d.as_secs_f64() * 1e6).round() / 1e3;
        eprintln!(
            "timings_ms {}",
            serde_json::json!({
                "snapshot": ms(timings.snapshot),
                "snapshot_cached": timings.snapshot_cached,
                "root_check": ms(timings.root_check),
                "path": ms(timings.path),
                "witness": ms(timings.witness),
                "prove": ms(timings.prove),
            })
        );
    }
    Ok(())
}
