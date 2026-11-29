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
    router, staff_router, AppState, Authenticator, BackendTokenAuthenticator, Clock, Config, DemoHeaderAuthenticator,
    HttpListLog, ListSource, RootSource, SignedLogRootSource, StaticRootSource, Store, SystemClock, Verifier, BACKEND_TOKEN_ENV, STAFF_TOKEN_ENV,
};
use zk_pof_modea_core::signed_log::{FileListLog, ListLog};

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
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let roots: Arc<dyn RootSource> = match cfg.list_source {
        ListSource::StaticFile => {
            tracing::warn!("DEMO WIRING: roots come from a static file, not from the chain");
            Arc::new(StaticRootSource::from_json_file(Path::new(&cfg.roots_file))?)
        }
        ListSource::SignedLog => {
            anyhow::ensure!(
                cfg.log_file.is_empty() != cfg.log_url.is_empty(),
                "list_source is signed_log: set exactly one of log_file and log_url"
            );
            let log: Arc<dyn ListLog> = if cfg.log_url.is_empty() {
                Arc::new(FileListLog(PathBuf::from(&cfg.log_file)))
            } else {
                tracing::info!(url = %cfg.log_url, reuse_secs = cfg.log_cache_secs, "the list log is read from a web address");
                Arc::new(HttpListLog::new(&cfg.log_url, std::time::Duration::from_secs(cfg.log_cache_secs))?)
            };
            let source = SignedLogRootSource::new(log, cfg.chain_id, cfg.oracle, clock.clone());
            // Refuse to start on a log that cannot be read or does not verify under the configured key.
            let state = source.load().context("the signed list log could not be read or does not verify")?;
            tracing::warn!(
                entries = state.len,
                publisher = %format!("0x{}", hex::encode(cfg.oracle)),
                "lists come from a publisher-signed log: they are the publisher's word, and nothing checks that other readers see the same log"
            );
            Arc::new(source)
        }
    };
    let store = Store::open(Path::new(&cfg.sqlite_path)).map_err(|e| anyhow::anyhow!("opening database: {e:?}"))?;
    let verifier = Verifier::new(cfg, toolchain, roots, store, clock)
        .map_err(|e| anyhow::anyhow!("refusing to start: {e} ({e:?})"))?;

    let auth: Arc<dyn Authenticator> =
        match std::env::var(BACKEND_TOKEN_ENV).ok().map(|t| t.trim().to_string()).filter(|t| !t.is_empty()) {
            Some(token) => {
                if token.len() < 24 {
                    tracing::warn!("{BACKEND_TOKEN_ENV} is short; use a long random value");
                }
                tracing::info!("customer routes require the backend token; the account still comes from x-account-id");
                Arc::new(BackendTokenAuthenticator::new(&token))
            }
            None => {
                tracing::warn!(
                    "DEMO WIRING: x-account-id header is trusted as authentication. Anyone who can reach this port can act as any account; set {BACKEND_TOKEN_ENV} before exposing it"
                );
                Arc::new(DemoHeaderAuthenticator)
            }
        };
    let verifier = Arc::new(verifier);
    let mut app = router(AppState { verifier: verifier.clone(), auth });
    // The staff routes exist only when a token is configured.
    match std::env::var(STAFF_TOKEN_ENV).ok().map(|t| t.trim().to_string()).filter(|t| !t.is_empty()) {
        Some(token) => {
            if token.len() < 24 {
                tracing::warn!("{STAFF_TOKEN_ENV} is short; use a long random value");
            }
            app = app.merge(staff_router(verifier, &token));
            tracing::warn!("staff routes mounted at /staff/v1; the token stands in for the bank's staff sign-in");
        }
        None => tracing::info!("{STAFF_TOKEN_ENV} is not set: staff routes are not mounted"),
    }
    let listener = tokio::net::TcpListener::bind(&bind).await.with_context(|| format!("binding {bind}"))?;
    tracing::info!(%bind, "mode A verifier listening");
    axum::serve(listener, app).await?;
    Ok(())
}
