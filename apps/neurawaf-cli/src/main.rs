use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::Context;
use clap::Parser;
use neurawaf_core::config::{AlertFormat, WafConfig, WafMode};
use neurawaf_proxy::{build_router, build_tls_acceptor, serve_tls, AppState};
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

    /// Override listen address (e.g. 0.0.0.0:8080 or 0.0.0.0:8443)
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

    /// Path to PEM TLS certificate chain (enables native HTTPS when paired with --tls-key)
    #[arg(long, env = "NEURAWAF_TLS_CERT")]
    tls_cert: Option<String>,

    /// Path to PEM TLS private key (enables native HTTPS when paired with --tls-cert)
    #[arg(long, env = "NEURAWAF_TLS_KEY")]
    tls_key: Option<String>,

    /// Optional webhook alert URL (enables webhook alerting when provided)
    #[arg(long, env = "NEURAWAF_WEBHOOK_URL")]
    webhook_url: Option<String>,

    /// Webhook alert format ("generic", "slack", or "discord")
    #[arg(long, env = "NEURAWAF_WEBHOOK_FORMAT")]
    webhook_format: Option<String>,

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
    if let Some(cert) = cli.tls_cert {
        config.tls.cert_path = Some(cert);
        config.tls.enabled = true;
    }
    if let Some(key) = cli.tls_key {
        config.tls.key_path = Some(key);
        config.tls.enabled = true;
    }
    if config.tls.enabled {
        config.auth.secure_cookie = true;
    }
    if let Some(webhook_url) = cli.webhook_url {
        if !webhook_url.trim().is_empty() {
            config.alerts.webhook_url = Some(webhook_url);
            config.alerts.enabled = true;
        }
    }
    if let Some(fmt) = cli.webhook_format {
        config.alerts.format = match fmt.to_ascii_lowercase().as_str() {
            "generic" => AlertFormat::Generic,
            "slack" => AlertFormat::Slack,
            "discord" => AlertFormat::Discord,
            other => {
                anyhow::bail!(
                    "invalid --webhook-format '{other}': expected 'generic', 'slack', or 'discord'"
                )
            }
        };
    }

    config.validate()?;

    let listen_addr: SocketAddr = config
        .server
        .listen_addr
        .parse()
        .with_context(|| format!("invalid listen_addr '{}'", config.server.listen_addr))?;

    let state = AppState::from_config_with_path(config.clone(), cli.config.clone())?;

    if !state.auth.is_enabled() {
        warn!("Control plane authentication is DISABLED (--disable-auth / auth.enabled = false)");
    } else if let Some(bootstrap_pwd) = state.auth.bootstrap_password() {
        warn!(
            username = %state.auth.username(),
            bootstrap_password = %bootstrap_pwd,
            "No admin password configured; generated ephemeral bootstrap password. Set NEURAWAF_ADMIN_PASSWORD in production."
        );
    }

    #[cfg(unix)]
    if cli.config.is_some() {
        let reload_state = state.clone();
        tokio::spawn(async move {
            match signal::unix::signal(signal::unix::SignalKind::hangup()) {
                Ok(mut sighup) => {
                    while sighup.recv().await.is_some() {
                        info!("Received SIGHUP; reloading NeuraWAF TOML configuration");
                        match reload_state.reload_from_file() {
                            Ok(summary) => {
                                info!(
                                    mode = ?summary.mode,
                                    sites = summary.sites_count,
                                    path_rate_limits = summary.path_rate_limits_count,
                                    dlp_enabled = summary.dlp_enabled,
                                    "SIGHUP configuration hot-reload succeeded"
                                );
                            }
                            Err(err) => {
                                warn!(
                                    error = %err,
                                    "SIGHUP configuration reload rejected; previous live configuration preserved"
                                );
                            }
                        }
                    }
                }
                Err(err) => {
                    warn!(error = %err, "Failed registering SIGHUP signal handler");
                }
            }
        });
    }

    let router = build_router(state);
    let listener = TcpListener::bind(listen_addr)
        .await
        .with_context(|| format!("failed to bind {listen_addr}"))?;

    let scheme = if config.tls.enabled { "https" } else { "http" };
    info!(
        listen = %listen_addr,
        panel_url = %format!("{scheme}://{listen_addr}/__neurawaf/"),
        prometheus_url = %format!("{scheme}://{listen_addr}/__neurawaf/prometheus"),
        upstream = %config.server.upstream_url,
        mode = ?config.policy.mode,
        ai_provider = ?config.ai.provider,
        auth_enabled = config.auth.enabled,
        tls_enabled = config.tls.enabled,
        "NeuraWAF started"
    );

    if config.tls.enabled {
        let cert_path = config
            .tls
            .cert_path
            .as_deref()
            .context("tls.cert_path missing")?;
        let key_path = config
            .tls
            .key_path
            .as_deref()
            .context("tls.key_path missing")?;
        let acceptor = build_tls_acceptor(cert_path, key_path)?;
        serve_tls(listener, acceptor, router, shutdown_signal())
            .await
            .context("TLS server exited with error")?;
    } else {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("server exited with error")?;
    }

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
