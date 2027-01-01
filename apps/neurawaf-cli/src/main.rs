use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::Context;
use clap::Parser;
use neurawaf_core::config::{WafConfig, WafMode};
use neurawaf_proxy::{build_router, AppState};
use tokio::net::TcpListener;
use tokio::signal;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "neurawaf",
    version,
    about = "NeuraWAF — AI-driven Web Application Firewall (WAF) and async reverse proxy"
)]
struct Cli {
    /// Path to TOML configuration file
    #[arg(short, long, env = "NEURAWAF_CONFIG")]
    config: Option<PathBuf>,

    /// Override listen address (e.g. 0.0.0.0:8080)
    #[arg(long, env = "NEURAWAF_LISTEN_ADDR")]
    listen: Option<String>,

    /// Override upstream origin URL (e.g. http://127.0.0.1:3000)
    #[arg(long, env = "NEURAWAF_UPSTREAM_URL")]
    upstream: Option<String>,

    /// Override WAF mode ("block" or "monitor")
    #[arg(long, env = "NEURAWAF_MODE")]
    mode: Option<String>,

    /// Override admin username for Control Panel authentication
    #[arg(long, env = "NEURAWAF_ADMIN_USERNAME")]
    admin_username: Option<String>,

    /// Override admin password for Control Panel authentication
    #[arg(long, env = "NEURAWAF_ADMIN_PASSWORD")]
    admin_password: Option<String>,

    /// Optional static Bearer API token for Control Plane automation
    #[arg(long, env = "NEURAWAF_API_TOKEN")]
    api_token: Option<String>,

    /// Disable authentication on Control Panel & Control Plane APIs (not recommended in production)
    #[arg(long, env = "NEURAWAF_DISABLE_AUTH", default_value_t = false)]
    disable_auth: bool,

    /// Override SQLite database path (e.g. /var/lib/neurawaf/neurawaf.db or :memory:)
    #[arg(long, env = "NEURAWAF_DB_PATH")]
    db_path: Option<String>,

    /// Disable SQLite persistence (run purely in memory)
    #[arg(long, env = "NEURAWAF_NO_STORAGE", default_value_t = false)]
    no_storage: bool,

    /// Output structured JSON logs
    #[arg(long, env = "NEURAWAF_JSON_LOGS", default_value_t = false)]
    json_logs: bool,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    init_tracing(cli.json_logs);

    let mut config = match &cli.config {
        Some(path) => WafConfig::from_file(path)
            .with_context(|| format!("failed to load config from {}", path.display()))?,
        None => WafConfig::default(),
    };

    if let Some(listen) = cli.listen {
        config.server.listen_addr = listen;
    }
    if let Some(upstream) = cli.upstream {
        config.server.upstream_url = upstream;
    }
    if let Some(mode) = cli.mode {
        config.policy.mode = match mode.to_ascii_lowercase().as_str() {
            "block" => WafMode::Block,
            "monitor" => WafMode::Monitor,
            other => anyhow::bail!("invalid --mode '{other}': expected 'block' or 'monitor'"),
        };
    }
    if let Some(username) = cli.admin_username {
        config.auth.username = username;
    }
    if let Some(password) = cli.admin_password {
        config.auth.password = Some(password);
    }
    if let Some(token) = cli.api_token {
        config.auth.api_token = Some(token);
    }
    if cli.disable_auth {
        config.auth.enabled = false;
    }
    if let Some(db_path) = cli.db_path {
        config.storage.path = db_path;
    }
    if cli.no_storage {
        config.storage.enabled = false;
    }

    config.validate()?;

    let listen_addr: SocketAddr = config
        .server
        .listen_addr
        .parse()
        .with_context(|| format!("invalid listen_addr '{}'", config.server.listen_addr))?;

    let state = AppState::from_config(config.clone())?;

    if !state.auth.is_enabled() {
        warn!("Control plane authentication is DISABLED (--disable-auth / auth.enabled = false)");
    } else if let Some(bootstrap_pwd) = state.auth.bootstrap_password() {
        warn!(
            username = %state.auth.username(),
            bootstrap_password = %bootstrap_pwd,
            "No admin password configured; generated ephemeral bootstrap password. Set NEURAWAF_ADMIN_PASSWORD in production."
        );
    }

    let router = build_router(state);

    let listener = TcpListener::bind(listen_addr)
        .await
        .with_context(|| format!("failed to bind {listen_addr}"))?;

    info!(
        listen = %listen_addr,
        panel_url = %format!("http://{listen_addr}/__neurawaf/"),
        upstream = %config.server.upstream_url,
        mode = ?config.policy.mode,
        ai_provider = ?config.ai.provider,
        auth_enabled = config.auth.enabled,
        "NeuraWAF started"
    );

    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .context("server exited with error")?;

    info!("NeuraWAF shut down cleanly");
    Ok(())
}

fn init_tracing(json_logs: bool) {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("neurawaf=info,neurawaf_proxy=info,neurawaf_ai=info"));

    if json_logs {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .json()
            .init();
    } else {
        tracing_subscriber::fmt().with_env_filter(filter).init();
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sigterm) = signal::unix::signal(signal::unix::SignalKind::terminate()) {
            sigterm.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
