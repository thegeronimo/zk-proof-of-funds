//! Mode A verifier service (see README in this crate).
//!
//! Usage: `zkpof-modea-verifier <config.json>` or set
//! `ZKPOF_MODEA_VERIFIER_CONFIG`. Demo wiring only: accounts come from the
//! `x-account-id` header and roots from a static JSON file.

use anyhow::Context;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use zk_pof_modea_toolchain::Toolchain;
use zk_pof_modea_verifier::{
    router, AppState, Config, DemoHeaderAuthenticator, StaticRootSource, Store, SystemClock, Verifier,
};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let path: PathBuf = std::env::args_os()
        .nth(1)
        .or_else(|| std::env::var_os("ZKPOF_MODEA_VERIFIER_CONFIG"))
        .map(PathBuf::from)
        .context("usage: zkpof-modea-verifier <config.json> (or set ZKPOF_MODEA_VERIFIER_CONFIG)")?;
    let cfg = Config::from_json_file(&path)?;
    let bind = cfg.bind.clone();

    let toolchain = Toolchain::locate_verifier().context("pinned Barretenberg toolchain not available")?;
    let roots = Arc::new(StaticRootSource::from_json_file(Path::new(&cfg.roots_file))?);
    let store = Store::open(Path::new(&cfg.sqlite_path)).map_err(|e| anyhow::anyhow!("opening database: {e:?}"))?;
    let verifier = Verifier::new(cfg, toolchain, roots, store, Arc::new(SystemClock))
        .map_err(|e| anyhow::anyhow!("refusing to start: {e} ({e:?})"))?;

    tracing::warn!("DEMO WIRING: x-account-id header is trusted as authentication; roots come from a static file");
    let app = router(AppState { verifier: Arc::new(verifier), auth: Arc::new(DemoHeaderAuthenticator) });
    let listener = tokio::net::TcpListener::bind(&bind).await.with_context(|| format!("binding {bind}"))?;
    tracing::info!(%bind, "mode A verifier listening");
    axum::serve(listener, app).await?;
    Ok(())
}
