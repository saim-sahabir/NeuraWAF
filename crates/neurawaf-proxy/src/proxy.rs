use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use axum::body::{to_bytes, Body};
use axum::extract::{ConnectInfo, Path as AxumPath, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Response, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::IntoResponse;
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use neurawaf_core::config::{
    AlertsConfig, ChallengeConfig, DlpAction, DlpConfig, PathRateLimitRule, PolicyConfig,
    SecurityHeadersConfig, SiteRoute, WafConfig, WafMode,
};
use neurawaf_core::events::{EventLog, SecurityEvent};
use neurawaf_core::metrics::{MetricsRegistry, PrometheusExtras};
use neurawaf_core::models::{
    CustomRule, CustomRuleAction, Decision, InspectionRequest, RuleTarget, ThreatCategory,
};
use neurawaf_core::net::IpEntry;
use neurawaf_engine::InspectionEngine;
use neurawaf_rules::RuleError;
use neurawaf_storage::Storage;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::broadcast;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::StreamExt;
use tracing::{error, info, warn};
use uuid::Uuid;

use crate::access_control::{IpAccessControl, IpAccessDecision};
use crate::alerts::AlertDispatcher;
use crate::auth::{AuthManager, LoginError};
use crate::challenge::ChallengeManager;
use crate::dlp::DlpInspector;
use crate::panel;
use crate::rate_limit::{IpRateLimiter, PathRateLimiter};
use crate::sites::SiteRouter;
use crate::upstream::{spawn_active_health_checker, UpstreamPool};

const DEFAULT_EVENT_LOG_CAPACITY: usize = 250;
const SSE_BROADCAST_CAPACITY: usize = 256;

#[derive(Debug, Clone, Serialize)]
pub struct ReloadSummary {
    pub reloaded_at: DateTime<Utc>,
    pub config_path: Option<String>,
    pub mode: WafMode,
    pub default_upstreams: Vec<String>,
    pub sites_count: usize,
    pub path_rate_limits_count: usize,
    pub dlp_enabled: bool,
    pub challenge_enabled: bool,
    pub trusted_proxies_count: usize,
}

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<WafConfig>,
    pub config_path: Option<PathBuf>,
    pub engine: Arc<InspectionEngine>,
    pub sites: Arc<SiteRouter>,
    pub upstreams: Arc<UpstreamPool>,
    pub rate_limiter: Arc<IpRateLimiter>,
    pub path_rate_limiter: Arc<PathRateLimiter>,
    pub access_control: Arc<IpAccessControl>,
    pub auth: Arc<AuthManager>,
    pub alerts: Arc<AlertDispatcher>,
    pub challenge: Arc<ChallengeManager>,
    pub dlp: Arc<DlpInspector>,
    pub trusted_proxies: Arc<RwLock<Vec<IpEntry>>>,
    pub security_headers: Arc<RwLock<SecurityHeadersConfig>>,
    pub storage: Option<Arc<Storage>>,
    pub metrics: Arc<MetricsRegistry>,
    pub events: Arc<EventLog>,
    pub event_tx: broadcast::Sender<SecurityEvent>,
    pub http_client: reqwest::Client,
}

impl AppState {
    pub fn from_config(config: WafConfig) -> anyhow::Result<Self> {
        Self::from_config_with_path(config, None)
    }

    pub fn from_config_with_path(
        config: WafConfig,
        config_path: Option<PathBuf>,
    ) -> anyhow::Result<Self> {
        config.validate()?;
        let engine = InspectionEngine::new(config.policy.clone(), &config.ai);
        let sites = SiteRouter::new(config.server.effective_upstreams(), config.sites.clone());
        let upstreams = UpstreamPool::new();
        let rate_limiter = IpRateLimiter::new(&config.rate_limit);
        let path_rate_limiter = PathRateLimiter::new(config.path_rate_limits.clone());
        let access_control = IpAccessControl::new();
        let auth = AuthManager::from_config(&config.auth);
        let alerts = AlertDispatcher::new(config.alerts.clone());
        let challenge = ChallengeManager::new(
            config.challenge.clone(),
            config.auth.secure_cookie || config.tls.enabled,
        );
        let dlp = DlpInspector::new(config.dlp.clone());
        let trusted_proxies: Vec<IpEntry> = config
            .server
            .trusted_proxies
            .iter()
            .filter_map(|raw| IpEntry::parse(raw).ok())
            .collect();
        let security_headers = RwLock::new(config.security_headers.clone());
        let events = EventLog::new(DEFAULT_EVENT_LOG_CAPACITY);
        let (event_tx, _) = broadcast::channel(SSE_BROADCAST_CAPACITY);

        let storage = if config.storage.enabled {
            let store = Storage::open(&config.storage.path, config.storage.max_events)?;

            if let Some(saved_policy) = store.load_policy()? {
                let _ = engine.update_policy(saved_policy);
            }

            if let Some(saved_alerts) = store.load_alerts_config()? {
                let _ = alerts.update_config(saved_alerts);
            }

            if let Some(saved_headers) = store.load_security_headers_config()? {
                if saved_headers.validate().is_ok() {
                    if let Ok(mut guard) = security_headers.write() {
                        *guard = saved_headers;
                    }
                }
            }

            if let Some(saved_challenge) = store.load_challenge_config()? {
                let _ = challenge.update_config(saved_challenge);
            }

            if let Some(saved_dlp) = store.load_dlp_config()? {
                let _ = dlp.update_config(saved_dlp);
            }

            let saved_path_rls = store.list_path_rate_limits()?;
            if !saved_path_rls.is_empty() {
                for rule in saved_path_rls {
                    let _ = path_rate_limiter.upsert(rule);
                }
            } else if !config.path_rate_limits.is_empty() {
                for rule in path_rate_limiter.list() {
                    let _ = store.upsert_path_rate_limit(&rule);
                }
            }

            let saved_ips = store.load_ip_lists()?;
            for entry in saved_ips.allowlist {
                access_control.add_allowed(entry);
            }
            for entry in saved_ips.blocklist {
                access_control.add_blocked(entry);
            }

            let saved_rules = store.list_custom_rules()?;
            let custom_count = saved_rules.len();
            engine.load_custom_rules(saved_rules);

            let saved_sites = store.list_sites()?;
            if !saved_sites.is_empty() {
                sites.load_sites(saved_sites);
            } else if !config.sites.is_empty() {
                for site in sites.list() {
                    let _ = store.upsert_site(&site);
                }
            }
            let site_count = sites.list().len();

            let saved_events = store.load_recent_events(DEFAULT_EVENT_LOG_CAPACITY)?;
            let events_count = saved_events.len();
            events.seed(saved_events);

            info!(
                db_path = %store.path_label(),
                custom_rules = custom_count,
                sites = site_count,
                restored_events = events_count,
                "Hydrated NeuraWAF state from SQLite storage"
            );

            Some(Arc::new(store))
        } else {
            None
        };

        upstreams.ensure_registered(&sites.all_upstream_urls());

        let http_client = reqwest::Client::builder()
            .timeout(Duration::from_secs(
                config.server.upstream_timeout_secs.max(1),
            ))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;

        let sites_arc = Arc::new(sites);
        let upstreams_arc = Arc::new(upstreams);

        if let Some(ref probe_path) = config.server.health_check_path {
            let trimmed = probe_path.trim();
            if !trimmed.is_empty() && tokio::runtime::Handle::try_current().is_ok() {
                spawn_active_health_checker(
                    Arc::clone(&upstreams_arc),
                    Arc::clone(&sites_arc),
                    trimmed.to_string(),
                    Duration::from_secs(config.server.health_check_interval_secs.max(2)),
                    http_client.clone(),
                );
            }
        }

        Ok(Self {
            config: Arc::new(config),
            config_path,
            engine: Arc::new(engine),
            sites: sites_arc,
            upstreams: upstreams_arc,
            rate_limiter: Arc::new(rate_limiter),
            path_rate_limiter: Arc::new(path_rate_limiter),
            access_control: Arc::new(access_control),
            auth: Arc::new(auth),
            alerts: Arc::new(alerts),
            challenge: Arc::new(challenge),
            dlp: Arc::new(dlp),
            trusted_proxies: Arc::new(RwLock::new(trusted_proxies)),
            security_headers: Arc::new(security_headers),
            storage,
            metrics: Arc::new(MetricsRegistry::new()),
            events: Arc::new(events),
            event_tx,
            http_client,
        })
    }

    /// Re-reads and validates the bound TOML configuration file and applies live reloadable settings
    /// with zero downtime. Leaves the existing live configuration intact if parsing or validation fails.
    pub fn reload_from_file(&self) -> Result<ReloadSummary, String> {
        let Some(ref path) = self.config_path else {
            return Err(
                "no TOML config file is bound to this instance (start with --config <path>)"
                    .to_string(),
            );
        };
        let next = WafConfig::from_file(path).map_err(|err| err.to_string())?;
        self.reload_from_config(next)
    }

    /// Validates and atomically applies hot-reloadable configuration sections without restarting.
    pub fn reload_from_config(&self, next: WafConfig) -> Result<ReloadSummary, String> {
        next.validate().map_err(|err| err.to_string())?;

        let parsed_proxies: Vec<IpEntry> = next
            .server
            .trusted_proxies
            .iter()
            .filter_map(|raw| IpEntry::parse(raw).ok())
            .collect();

        let updated_policy = self
            .engine
            .update_policy(next.policy.clone())
            .map_err(|e| e.to_string())?;
        let updated_alerts = self.alerts.update_config(next.alerts.clone())?;
        let updated_challenge = self.challenge.update_config(next.challenge.clone())?;
        let updated_dlp = self.dlp.update_config(next.dlp.clone())?;

        if let Ok(mut guard) = self.security_headers.write() {
            *guard = next.security_headers.clone();
        }
        if let Ok(mut guard) = self.trusted_proxies.write() {
            *guard = parsed_proxies.clone();
        }

        self.sites
            .update_default_upstreams(next.server.effective_upstreams());
        if !next.sites.is_empty() {
            self.sites.load_sites(next.sites.clone());
        }
        self.upstreams
            .ensure_registered(&self.sites.all_upstream_urls());

        if !next.path_rate_limits.is_empty() {
            self.path_rate_limiter
                .replace_all(next.path_rate_limits.clone());
        }

        if let Some(store) = &self.storage {
            let _ = store.save_policy(&updated_policy);
            let _ = store.save_alerts_config(&updated_alerts);
            let _ = store.save_security_headers_config(&next.security_headers);
            let _ = store.save_challenge_config(&updated_challenge);
            let _ = store.save_dlp_config(&updated_dlp);
            for site in self.sites.list() {
                let _ = store.upsert_site(&site);
            }
            for rule in self.path_rate_limiter.list() {
                let _ = store.upsert_path_rate_limit(&rule);
            }
        }

        let summary = ReloadSummary {
            reloaded_at: Utc::now(),
            config_path: self
                .config_path
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned()),
            mode: updated_policy.mode,
            default_upstreams: self.sites.default_upstreams(),
            sites_count: self.sites.list().len(),
            path_rate_limits_count: self.path_rate_limiter.list().len(),
            dlp_enabled: updated_dlp.enabled,
            challenge_enabled: updated_challenge.enabled,
            trusted_proxies_count: parsed_proxies.len(),
        };

        info!(
            mode = ?summary.mode,
            sites = summary.sites_count,
            path_rate_limits = summary.path_rate_limits_count,
            dlp_enabled = summary.dlp_enabled,
            challenge_enabled = summary.challenge_enabled,
            trusted_proxies = summary.trusted_proxies_count,
            "Hot-reloaded NeuraWAF configuration cleanly"
        );

        Ok(summary)
    }

    fn record_event(&self, event: SecurityEvent) {
        if let Some(store) = &self.storage {
            if let Err(err) = store.insert_event(&event) {
                warn!(error = %err, "Failed persisting security event to SQLite");
            }
        }
        self.alerts
            .notify_if_needed(event.clone(), Arc::clone(&self.metrics));
        let _ = self.event_tx.send(event.clone());
        self.events.push(event);
    }

    fn security_headers_snapshot(&self) -> SecurityHeadersConfig {
        self.security_headers
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    fn trusted_proxies_snapshot(&self) -> Vec<IpEntry> {
        self.trusted_proxies
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }
}

pub fn build_router(state: AppState) -> Router {
    let protected_control_plane = Router::new()
        .route("/__neurawaf/metrics", get(metrics_handler))
        .route("/__neurawaf/prometheus", get(prometheus_handler))
        .route("/__neurawaf/api/overview", get(overview_handler))
        .route("/__neurawaf/api/reload", post(reload_config_handler))
        .route(
            "/__neurawaf/api/events",
            get(list_events_handler).delete(clear_events_handler),
        )
        .route("/__neurawaf/api/events/export", get(export_events_handler))
        .route("/__neurawaf/api/events/stream", get(events_stream_handler))
        .route("/__neurawaf/api/upstreams", get(list_upstreams_handler))
        .route(
            "/__neurawaf/api/policy",
            get(get_policy_handler).put(update_policy_handler),
        )
        .route(
            "/__neurawaf/api/security-headers",
            get(get_security_headers_handler).put(update_security_headers_handler),
        )
        .route(
            "/__neurawaf/api/challenge",
            get(get_challenge_handler).put(update_challenge_handler),
        )
        .route(
            "/__neurawaf/api/dlp",
            get(get_dlp_handler).put(update_dlp_handler),
        )
        .route(
            "/__neurawaf/api/rate-limits",
            get(list_rate_limits_handler).post(create_rate_limit_handler),
        )
        .route(
            "/__neurawaf/api/rate-limits/{id}",
            patch(patch_rate_limit_handler).delete(delete_rate_limit_handler),
        )
        .route(
            "/__neurawaf/api/ip-lists",
            get(get_ip_lists_handler)
                .post(add_ip_list_handler)
                .delete(remove_ip_list_handler),
        )
        .route(
            "/__neurawaf/api/rules",
            get(list_rules_handler).post(create_rule_handler),
        )
        .route(
            "/__neurawaf/api/rules/{id}",
            patch(patch_rule_handler).delete(delete_rule_handler),
        )
        .route(
            "/__neurawaf/api/sites",
            get(list_sites_handler).post(create_site_handler),
        )
        .route(
            "/__neurawaf/api/sites/{id}",
            patch(patch_site_handler).delete(delete_site_handler),
        )
        .route(
            "/__neurawaf/api/alerts",
            get(get_alerts_handler).put(update_alerts_handler),
        )
        .route("/__neurawaf/api/alerts/test", post(test_alert_handler))
        .route("/__neurawaf/api/ai-intel", get(ai_intel_handler))
        .route(
            "/__neurawaf/api/ai-intel/ip/{ip}",
            delete(reset_ip_behavior_handler),
        )
        .route("/__neurawaf/api/inspect", post(dry_run_inspect_handler))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_control_plane_auth,
        ));

    Router::new()
        // Embedded Web Control Panel assets (public shell; APIs require auth)
        .route("/__neurawaf", get(panel::serve_index))
        .route("/__neurawaf/", get(panel::serve_index))
        .route("/__neurawaf/styles.css", get(panel::serve_styles))
        .route("/__neurawaf/app.js", get(panel::serve_app_js))
        // Public liveness probe, browser PoW verification & authentication endpoints
        .route("/__neurawaf/health", get(health_handler))
        .route(
            "/__neurawaf/challenge/verify",
            post(challenge_verify_handler),
        )
        .route("/__neurawaf/api/auth/status", get(auth_status_handler))
        .route("/__neurawaf/api/auth/login", post(auth_login_handler))
        .route("/__neurawaf/api/auth/logout", post(auth_logout_handler))
        // Protected Control Plane APIs
        .merge(protected_control_plane)
        .fallback(proxy_handler)
        .with_state(state)
}

async fn require_control_plane_auth(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response<Body> {
    if state.auth.authenticate_headers(req.headers()).is_some() {
        return next.run(req).await;
    }

    let mut resp = (
        StatusCode::UNAUTHORIZED,
        Json(json!({
            "error": "unauthorized",
            "message": "Authentication required to access NeuraWAF control plane",
        })),
    )
        .into_response();
    resp.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static("Bearer realm=\"NeuraWAF\""),
    );
    resp
}

async fn health_handler(State(state): State<AppState>) -> impl IntoResponse {
    Json(json!({
        "status": "ok",
        "service": "neurawaf",
        "version": env!("CARGO_PKG_VERSION"),
        "auth_enabled": state.auth.is_enabled(),
        "storage_enabled": state.storage.is_some(),
        "tls_enabled": state.config.tls.enabled,
    }))
}

async fn auth_status_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let authenticated_user = state.auth.authenticate_headers(&headers);
    Json(json!({
        "enabled": state.auth.is_enabled(),
        "authenticated": authenticated_user.is_some(),
        "username": authenticated_user,
    }))
}

#[derive(Debug, Deserialize)]
struct LoginRequest {
    username: String,
    password: String,
}

async fn auth_login_handler(State(state): State<AppState>, req: Request) -> Response<Body> {
    let trusted = state.trusted_proxies_snapshot();
    let client_ip = extract_client_ip(&req, &trusted);
    let body_bytes = match to_bytes(req.into_body(), 8 * 1024).await {
        Ok(b) => b,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "invalid_login_payload" })),
            )
                .into_response();
        }
    };

    let payload: LoginRequest = match serde_json::from_slice(&body_bytes) {
        Ok(p) => p,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "invalid_login_payload" })),
            )
                .into_response();
        }
    };

    match state
        .auth
        .login(client_ip, &payload.username, &payload.password)
    {
        Ok(token) => {
            info!(client_ip = %client_ip, username = %state.auth.username(), "Control plane login succeeded");
            let mut resp = (
                StatusCode::OK,
                Json(json!({
                    "authenticated": true,
                    "username": state.auth.username(),
                })),
            )
                .into_response();
            if let Ok(cookie_val) = HeaderValue::from_str(&state.auth.build_session_cookie(&token))
            {
                resp.headers_mut().insert(header::SET_COOKIE, cookie_val);
            }
            resp
        }
        Err(LoginError::InvalidCredentials) => {
            warn!(client_ip = %client_ip, username = %payload.username, "Control plane login rejected: invalid credentials");
            (
                StatusCode::UNAUTHORIZED,
                Json(json!({
                    "error": "invalid_credentials",
                    "message": "Invalid username or password",
                })),
            )
                .into_response()
        }
        Err(LoginError::RateLimited { retry_after_secs }) => {
            warn!(client_ip = %client_ip, retry_after_secs, "Control plane login rate limited");
            let mut resp = (
                StatusCode::TOO_MANY_REQUESTS,
                Json(json!({
                    "error": "login_rate_limited",
                    "message": "Too many login attempts; please wait before retrying",
                    "retry_after_secs": retry_after_secs,
                })),
            )
                .into_response();
            if let Ok(val) = HeaderValue::from_str(&retry_after_secs.to_string()) {
                resp.headers_mut().insert(header::RETRY_AFTER, val);
            }
            resp
        }
    }
}

async fn auth_logout_handler(State(state): State<AppState>, headers: HeaderMap) -> Response<Body> {
    state.auth.logout(&headers);
    let mut resp = (StatusCode::OK, Json(json!({ "authenticated": false }))).into_response();
    if let Ok(cookie_val) = HeaderValue::from_str(&state.auth.build_clear_cookie()) {
        resp.headers_mut().insert(header::SET_COOKIE, cookie_val);
    }
    resp
}

async fn overview_handler(State(state): State<AppState>) -> impl IntoResponse {
    let storage_info = match &state.storage {
        Some(store) => json!({ "enabled": true, "path": store.path_label() }),
        None => json!({ "enabled": false, "path": null }),
    };

    let all_upstreams = state.sites.all_upstream_urls();
    let trusted_proxies = state.trusted_proxies_snapshot();
    Json(json!({
        "health": {
            "status": "ok",
            "service": "neurawaf",
            "version": env!("CARGO_PKG_VERSION"),
            "mode": state.engine.mode(),
            "ai_analyzer": state.engine.analyzer_name(),
            "upstream": state.sites.default_upstream(),
            "default_upstreams": state.sites.default_upstreams(),
            "auth_enabled": state.auth.is_enabled(),
            "tls_enabled": state.config.tls.enabled,
            "trusted_proxies": trusted_proxies,
            "config_path": state.config_path.as_ref().map(|p| p.to_string_lossy().into_owned()),
        },
        "storage": storage_info,
        "metrics": state.metrics.snapshot(),
        "events": state.events.list(100, None),
        "policy": state.engine.policy(),
        "security_headers": state.security_headers_snapshot(),
        "challenge": state.challenge.config(),
        "dlp": state.dlp.config(),
        "alerts": state.alerts.config(),
        "rate_limit": state.config.rate_limit,
        "path_rate_limits": state.path_rate_limiter.list(),
        "ip_lists": state.access_control.snapshot(),
        "builtin_rule_count": state.engine.builtin_rule_count(),
        "custom_rules": state.engine.list_custom_rules(),
        "sites": state.sites.list(),
        "upstreams": state.upstreams.snapshot(&all_upstreams),
        "ai_intel": state.engine.ai_intel_snapshot(25),
    }))
}

async fn reload_config_handler(State(state): State<AppState>) -> Response<Body> {
    match state.reload_from_file() {
        Ok(summary) => (StatusCode::OK, Json(summary)).into_response(),
        Err(err) => (StatusCode::BAD_REQUEST, Json(json!({ "error": err }))).into_response(),
    }
}

async fn metrics_handler(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.metrics.snapshot())
}

async fn prometheus_handler(State(state): State<AppState>) -> Response<Body> {
    let rules = state.engine.list_custom_rules();
    let ips = state.access_control.snapshot();
    let sites = state.sites.list();
    let upstreams = state.upstreams.snapshot(&state.sites.all_upstream_urls());
    let path_rls = state.path_rate_limiter.list();
    let extras = PrometheusExtras {
        custom_rules_total: rules.len(),
        custom_rules_enabled: rules.iter().filter(|r| r.enabled).count(),
        ip_blocklist_size: ips.blocklist.len(),
        ip_allowlist_size: ips.allowlist.len(),
        sites_total: sites.len(),
        sites_enabled: sites.iter().filter(|s| s.enabled).count(),
        upstreams_total: upstreams.len(),
        upstreams_healthy: upstreams.iter().filter(|u| u.healthy).count(),
        path_rate_limits_total: path_rls.len(),
        path_rate_limits_enabled: path_rls.iter().filter(|r| r.enabled).count(),
    };
    let body = state.metrics.render_prometheus(extras);
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
        .into_response()
}

async fn get_alerts_handler(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.alerts.config())
}

async fn update_alerts_handler(
    State(state): State<AppState>,
    Json(next_alerts): Json<AlertsConfig>,
) -> Response<Body> {
    match state.alerts.update_config(next_alerts) {
        Ok(updated) => {
            if let Some(store) = &state.storage {
                if let Err(err) = store.save_alerts_config(&updated) {
                    warn!(error = %err, "Failed persisting alerts config to SQLite");
                }
            }
            info!(
                enabled = updated.enabled,
                format = ?updated.format,
                min_score = updated.min_score,
                "Updated webhook alert configuration"
            );
            (StatusCode::OK, Json(updated)).into_response()
        }
        Err(err) => (StatusCode::BAD_REQUEST, Json(json!({ "error": err }))).into_response(),
    }
}

async fn test_alert_handler(State(state): State<AppState>) -> Response<Body> {
    match state.alerts.send_test_alert(&state.metrics).await {
        Ok(()) => (StatusCode::OK, Json(json!({ "delivered": true }))).into_response(),
        Err(err) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "delivered": false, "error": err })),
        )
            .into_response(),
    }
}

async fn get_challenge_handler(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.challenge.config())
}

async fn update_challenge_handler(
    State(state): State<AppState>,
    Json(next_cfg): Json<ChallengeConfig>,
) -> Response<Body> {
    match state.challenge.update_config(next_cfg) {
        Ok(updated) => {
            if let Some(store) = &state.storage {
                if let Err(err) = store.save_challenge_config(&updated) {
                    warn!(error = %err, "Failed persisting bot challenge config to SQLite");
                }
            }
            info!(
                enabled = updated.enabled,
                min_score = updated.min_score,
                difficulty_bits = updated.difficulty_bits,
                "Updated bot Proof-of-Work challenge configuration"
            );
            (StatusCode::OK, Json(updated)).into_response()
        }
        Err(err) => (StatusCode::BAD_REQUEST, Json(json!({ "error": err }))).into_response(),
    }
}

async fn get_dlp_handler(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.dlp.config())
}

async fn update_dlp_handler(
    State(state): State<AppState>,
    Json(next_cfg): Json<DlpConfig>,
) -> Response<Body> {
    match state.dlp.update_config(next_cfg) {
        Ok(updated) => {
            if let Some(store) = &state.storage {
                if let Err(err) = store.save_dlp_config(&updated) {
                    warn!(error = %err, "Failed persisting DLP config to SQLite");
                }
            }
            info!(
                enabled = updated.enabled,
                action = ?updated.action,
                "Updated outbound response DLP configuration"
            );
            (StatusCode::OK, Json(updated)).into_response()
        }
        Err(err) => (StatusCode::BAD_REQUEST, Json(json!({ "error": err }))).into_response(),
    }
}

async fn list_rate_limits_handler(State(state): State<AppState>) -> impl IntoResponse {
    Json(json!({
        "global": state.config.rate_limit,
        "rules": state.path_rate_limiter.list(),
    }))
}

#[derive(Debug, Deserialize)]
struct CreateRateLimitRequest {
    id: Option<String>,
    #[serde(default)]
    name: String,
    path_prefix: String,
    #[serde(default)]
    methods: Vec<String>,
    requests_per_window: u32,
    window_secs: u64,
    #[serde(default = "default_true")]
    enabled: bool,
}

async fn create_rate_limit_handler(
    State(state): State<AppState>,
    Json(payload): Json<CreateRateLimitRequest>,
) -> Response<Body> {
    let rule = PathRateLimitRule {
        id: payload.id.unwrap_or_default(),
        name: payload.name,
        path_prefix: payload.path_prefix,
        methods: payload.methods,
        requests_per_window: payload.requests_per_window,
        window_secs: payload.window_secs,
        enabled: payload.enabled,
    };

    match state.path_rate_limiter.upsert(rule) {
        Ok(saved) => {
            if let Some(store) = &state.storage {
                if let Err(err) = store.upsert_path_rate_limit(&saved) {
                    warn!(error = %err, rule_id = %saved.id, "Failed persisting path rate-limit rule to SQLite");
                }
            }
            info!(
                rule_id = %saved.id,
                path_prefix = %saved.path_prefix,
                limit = saved.requests_per_window,
                window_secs = saved.window_secs,
                "Saved per-path rate-limit rule"
            );
            (StatusCode::CREATED, Json(saved)).into_response()
        }
        Err(err) => (StatusCode::BAD_REQUEST, Json(json!({ "error": err }))).into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct PatchRateLimitRequest {
    enabled: bool,
}

async fn patch_rate_limit_handler(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    Json(payload): Json<PatchRateLimitRequest>,
) -> Response<Body> {
    match state.path_rate_limiter.set_enabled(&id, payload.enabled) {
        Ok(updated) => {
            if let Some(store) = &state.storage {
                if let Err(err) = store.upsert_path_rate_limit(&updated) {
                    warn!(error = %err, rule_id = %updated.id, "Failed updating path rate-limit rule in SQLite");
                }
            }
            (StatusCode::OK, Json(updated)).into_response()
        }
        Err(err) => (StatusCode::NOT_FOUND, Json(json!({ "error": err }))).into_response(),
    }
}

async fn delete_rate_limit_handler(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
) -> Response<Body> {
    if !state.path_rate_limiter.delete(&id) {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("rate-limit rule '{id}' not found") })),
        )
            .into_response();
    }
    if let Some(store) = &state.storage {
        if let Err(err) = store.delete_path_rate_limit(&id) {
            warn!(error = %err, rule_id = %id, "Failed deleting path rate-limit rule from SQLite");
        }
    }
    info!(rule_id = %id, "Deleted per-path rate-limit rule");
    (StatusCode::OK, Json(json!({ "deleted": true, "id": id }))).into_response()
}

#[derive(Debug, Deserialize)]
struct ChallengeVerifyPayload {
    token: String,
    solution: String,
}

async fn challenge_verify_handler(State(state): State<AppState>, req: Request) -> Response<Body> {
    let trusted = state.trusted_proxies_snapshot();
    let client_ip = extract_client_ip(&req, &trusted);
    let body_bytes = match to_bytes(req.into_body(), 4 * 1024).await {
        Ok(b) => b,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "verified": false, "error": "invalid_challenge_payload" })),
            )
                .into_response();
        }
    };
    let payload: ChallengeVerifyPayload = match serde_json::from_slice(&body_bytes) {
        Ok(p) => p,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "verified": false, "error": "invalid_challenge_payload" })),
            )
                .into_response();
        }
    };

    match state
        .challenge
        .verify_solution(client_ip, &payload.token, &payload.solution)
    {
        Ok(cookie_val) => {
            info!(client_ip = %client_ip, "Client passed SHA-256 Proof-of-Work bot challenge");
            let mut resp = (StatusCode::OK, Json(json!({ "verified": true }))).into_response();
            if let Ok(val) =
                HeaderValue::from_str(&state.challenge.build_clearance_cookie(&cookie_val))
            {
                resp.headers_mut().insert(header::SET_COOKIE, val);
            }
            resp
        }
        Err(reason) => {
            warn!(client_ip = %client_ip, reason, "Bot Proof-of-Work challenge verification failed");
            (
                StatusCode::FORBIDDEN,
                Json(json!({ "verified": false, "error": reason })),
            )
                .into_response()
        }
    }
}

#[derive(Debug, Deserialize)]
struct EventsQuery {
    limit: Option<usize>,
    decision: Option<Decision>,
}

async fn list_events_handler(
    State(state): State<AppState>,
    Query(query): Query<EventsQuery>,
) -> impl IntoResponse {
    let limit = query.limit.unwrap_or(50);
    Json(state.events.list(limit, query.decision))
}

async fn events_stream_handler(
    State(state): State<AppState>,
) -> Sse<impl tokio_stream::Stream<Item = Result<SseEvent, Infallible>>> {
    let rx = state.event_tx.subscribe();
    let initial = tokio_stream::once(Ok::<SseEvent, Infallible>(
        SseEvent::default()
            .event("connected")
            .data(json!({ "status": "connected" }).to_string()),
    ));
    let live = BroadcastStream::new(rx).filter_map(|item| match item {
        Ok(event) => serde_json::to_string(&event).ok().map(|payload| {
            Ok::<SseEvent, Infallible>(SseEvent::default().event("security_event").data(payload))
        }),
        Err(_) => None,
    });
    Sse::new(initial.chain(live)).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("ping"),
    )
}

async fn list_upstreams_handler(State(state): State<AppState>) -> impl IntoResponse {
    let all_urls = state.sites.all_upstream_urls();
    Json(json!({
        "default_upstreams": state.sites.default_upstreams(),
        "upstreams": state.upstreams.snapshot(&all_urls),
    }))
}

#[derive(Debug, Deserialize)]
struct ExportEventsQuery {
    format: Option<String>,
    limit: Option<usize>,
    decision: Option<Decision>,
}

async fn export_events_handler(
    State(state): State<AppState>,
    Query(query): Query<ExportEventsQuery>,
) -> Response<Body> {
    let limit = query.limit.unwrap_or(1_000).clamp(1, 10_000);
    let mut events = if let Some(store) = &state.storage {
        store
            .load_recent_events(limit)
            .unwrap_or_else(|_| state.events.list(limit, None))
    } else {
        state.events.list(limit, None)
    };
    if let Some(dec) = query.decision {
        events.retain(|e| e.decision == dec);
    }

    let fmt = query
        .format
        .as_deref()
        .unwrap_or("csv")
        .trim()
        .to_ascii_lowercase();

    if fmt == "json" {
        let report = json!({
            "service": "neurawaf",
            "exported_at": Utc::now().to_rfc3339(),
            "count": events.len(),
            "events": events,
        });
        let body = serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string());
        return (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "application/json; charset=utf-8"),
                (
                    header::CONTENT_DISPOSITION,
                    "attachment; filename=\"neurawaf-audit-events.json\"",
                ),
            ],
            body,
        )
            .into_response();
    }

    let mut csv = String::from(
        "timestamp,request_id,client_ip,method,path,query,decision,combined_score,rule_score,ai_score,matched_rules,ai_signals,latency_us,ai_reasoning\n",
    );
    for ev in &events {
        let rules = ev
            .findings
            .iter()
            .map(|f| f.rule_id.as_str())
            .collect::<Vec<_>>()
            .join("|");
        let signals = ev.ai_signals.join("|");
        let dec = match ev.decision {
            Decision::Allow => "allow",
            Decision::MonitorFlag => "monitor_flag",
            Decision::Challenged => "challenged",
            Decision::Block => "block",
            Decision::RateLimited => "rate_limited",
        };
        let row = [
            csv_cell(&ev.timestamp.to_rfc3339()),
            csv_cell(&ev.request_id),
            csv_cell(&ev.client_ip.to_string()),
            csv_cell(&ev.method),
            csv_cell(&ev.path),
            csv_cell(ev.query.as_deref().unwrap_or("")),
            csv_cell(dec),
            format!("{:.3}", ev.combined_score),
            format!("{:.3}", ev.rule_score),
            format!("{:.3}", ev.ai_score),
            csv_cell(&rules),
            csv_cell(&signals),
            ev.latency_us.to_string(),
            csv_cell(&ev.ai_reasoning),
        ];
        csv.push_str(&row.join(","));
        csv.push('\n');
    }

    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"neurawaf-audit-events.csv\"",
            ),
        ],
        csv,
    )
        .into_response()
}

/// Escapes an RFC 4180 CSV field and neutralizes spreadsheet formula injection (`=`, `+`, `-`, `@`).
fn csv_cell(raw: &str) -> String {
    let trimmed_start = raw.trim_start();
    let needs_formula_guard = trimmed_start
        .chars()
        .next()
        .is_some_and(|c| matches!(c, '=' | '+' | '-' | '@'));
    let guarded = if needs_formula_guard {
        format!("'{raw}")
    } else {
        raw.to_string()
    };
    if guarded.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", guarded.replace('"', "\"\""))
    } else {
        guarded
    }
}

async fn clear_events_handler(State(state): State<AppState>) -> impl IntoResponse {
    state.events.clear();
    if let Some(store) = &state.storage {
        if let Err(err) = store.clear_events() {
            warn!(error = %err, "Failed clearing persisted events from SQLite");
        }
    }
    Json(json!({ "cleared": true }))
}

async fn get_policy_handler(State(state): State<AppState>) -> impl IntoResponse {
    Json(json!({
        "policy": state.engine.policy(),
        "ai_analyzer": state.engine.analyzer_name(),
        "rate_limit": state.config.rate_limit,
    }))
}

async fn update_policy_handler(
    State(state): State<AppState>,
    Json(next_policy): Json<PolicyConfig>,
) -> Response<Body> {
    match state.engine.update_policy(next_policy) {
        Ok(updated) => {
            if let Some(store) = &state.storage {
                if let Err(err) = store.save_policy(&updated) {
                    warn!(error = %err, "Failed persisting policy to SQLite");
                }
            }
            info!(
                mode = ?updated.mode,
                threshold = updated.block_threshold,
                rule_weight = updated.rule_weight,
                ai_weight = updated.ai_weight,
                "Updated runtime WAF policy via control panel"
            );
            (
                StatusCode::OK,
                Json(json!({
                    "policy": updated,
                    "ai_analyzer": state.engine.analyzer_name(),
                })),
            )
                .into_response()
        }
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

async fn get_security_headers_handler(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.security_headers_snapshot())
}

async fn update_security_headers_handler(
    State(state): State<AppState>,
    Json(mut next_headers): Json<SecurityHeadersConfig>,
) -> Response<Body> {
    // Normalize empty string fields to None so clearing an input disables that header cleanly.
    normalize_optional_header(&mut next_headers.x_content_type_options);
    normalize_optional_header(&mut next_headers.x_frame_options);
    normalize_optional_header(&mut next_headers.referrer_policy);
    normalize_optional_header(&mut next_headers.hsts);
    normalize_optional_header(&mut next_headers.content_security_policy);
    normalize_optional_header(&mut next_headers.permissions_policy);

    if let Err(err) = next_headers.validate() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response();
    }

    if let Ok(mut guard) = state.security_headers.write() {
        *guard = next_headers.clone();
    }
    if let Some(store) = &state.storage {
        if let Err(err) = store.save_security_headers_config(&next_headers) {
            warn!(error = %err, "Failed persisting security headers config to SQLite");
        }
    }
    info!(
        enabled = next_headers.enabled,
        strip_server_headers = next_headers.strip_server_headers,
        "Updated security response headers configuration"
    );
    (StatusCode::OK, Json(next_headers)).into_response()
}

fn normalize_optional_header(opt: &mut Option<String>) {
    if let Some(val) = opt {
        let trimmed = val.trim();
        if trimmed.is_empty() {
            *opt = None;
        } else {
            *val = trimmed.to_string();
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum IpListKind {
    Blocklist,
    Allowlist,
}

#[derive(Debug, Deserialize)]
struct IpListMutation {
    ip: IpEntry,
    list: IpListKind,
}

async fn get_ip_lists_handler(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.access_control.snapshot())
}

async fn add_ip_list_handler(
    State(state): State<AppState>,
    Json(payload): Json<IpListMutation>,
) -> impl IntoResponse {
    let kind_str = match payload.list {
        IpListKind::Blocklist => {
            state.access_control.add_blocked(payload.ip);
            "blocklist"
        }
        IpListKind::Allowlist => {
            state.access_control.add_allowed(payload.ip);
            "allowlist"
        }
    };
    if let Some(store) = &state.storage {
        if let Err(err) = store.upsert_ip(payload.ip, kind_str) {
            warn!(error = %err, "Failed persisting IP list entry to SQLite");
        }
    }
    Json(state.access_control.snapshot())
}

async fn remove_ip_list_handler(
    State(state): State<AppState>,
    Json(payload): Json<IpListMutation>,
) -> impl IntoResponse {
    let kind_str = match payload.list {
        IpListKind::Blocklist => {
            state.access_control.remove_blocked(payload.ip);
            "blocklist"
        }
        IpListKind::Allowlist => {
            state.access_control.remove_allowed(payload.ip);
            "allowlist"
        }
    };
    if let Some(store) = &state.storage {
        if let Err(err) = store.delete_ip(payload.ip, kind_str) {
            warn!(error = %err, "Failed deleting IP list entry from SQLite");
        }
    }
    Json(state.access_control.snapshot())
}

async fn list_rules_handler(State(state): State<AppState>) -> impl IntoResponse {
    Json(json!({
        "builtin_rule_count": state.engine.builtin_rule_count(),
        "custom_rules": state.engine.list_custom_rules(),
    }))
}

#[derive(Debug, Deserialize)]
struct CreateCustomRuleRequest {
    id: Option<String>,
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default = "default_custom_category")]
    category: ThreatCategory,
    #[serde(default)]
    target: RuleTarget,
    pattern: String,
    #[serde(default = "default_custom_severity")]
    severity: f32,
    #[serde(default)]
    action: CustomRuleAction,
    #[serde(default = "default_true")]
    enabled: bool,
}

fn default_custom_category() -> ThreatCategory {
    ThreatCategory::CustomRule
}

fn default_custom_severity() -> f32 {
    0.90
}

fn default_true() -> bool {
    true
}

async fn create_rule_handler(
    State(state): State<AppState>,
    Json(payload): Json<CreateCustomRuleRequest>,
) -> Response<Body> {
    let id = payload
        .id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            let short = &Uuid::new_v4().simple().to_string()[..8].to_ascii_uppercase();
            format!("CUSTOM-{short}")
        });

    let rule = CustomRule {
        id,
        name: payload.name.trim().to_string(),
        description: payload.description.trim().to_string(),
        category: payload.category,
        target: payload.target,
        pattern: payload.pattern,
        severity: payload.severity,
        action: payload.action,
        enabled: payload.enabled,
        created_at: Utc::now(),
    };

    match state.engine.upsert_custom_rule(rule) {
        Ok(saved) => {
            if let Some(store) = &state.storage {
                if let Err(err) = store.upsert_custom_rule(&saved) {
                    warn!(error = %err, rule_id = %saved.id, "Failed persisting custom rule to SQLite");
                }
            }
            info!(rule_id = %saved.id, name = %saved.name, action = ?saved.action, "Created custom WAF rule");
            (StatusCode::CREATED, Json(saved)).into_response()
        }
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct PatchCustomRuleRequest {
    enabled: bool,
}

async fn patch_rule_handler(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    Json(payload): Json<PatchCustomRuleRequest>,
) -> Response<Body> {
    match state.engine.set_custom_rule_enabled(&id, payload.enabled) {
        Ok(updated) => {
            if let Some(store) = &state.storage {
                if let Err(err) = store.upsert_custom_rule(&updated) {
                    warn!(error = %err, rule_id = %updated.id, "Failed updating custom rule in SQLite");
                }
            }
            (StatusCode::OK, Json(updated)).into_response()
        }
        Err(RuleError::NotFound(missing)) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("custom rule '{missing}' not found") })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

async fn delete_rule_handler(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
) -> Response<Body> {
    let removed = state.engine.delete_custom_rule(&id);
    if !removed {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("custom rule '{id}' not found") })),
        )
            .into_response();
    }
    if let Some(store) = &state.storage {
        if let Err(err) = store.delete_custom_rule(&id) {
            warn!(error = %err, rule_id = %id, "Failed deleting custom rule from SQLite");
        }
    }
    info!(rule_id = %id, "Deleted custom WAF rule");
    (StatusCode::OK, Json(json!({ "deleted": true, "id": id }))).into_response()
}

async fn list_sites_handler(State(state): State<AppState>) -> impl IntoResponse {
    Json(json!({
        "default_upstream": state.sites.default_upstream(),
        "default_upstreams": state.sites.default_upstreams(),
        "sites": state.sites.list(),
    }))
}

#[derive(Debug, Deserialize)]
struct CreateSiteRequest {
    id: Option<String>,
    #[serde(default)]
    name: String,
    host: String,
    #[serde(default)]
    upstream_url: String,
    #[serde(default)]
    upstream_urls: Vec<String>,
    #[serde(default)]
    mode: Option<WafMode>,
    #[serde(default)]
    block_threshold: Option<f32>,
    #[serde(default = "default_true")]
    preserve_host: bool,
    #[serde(default = "default_true")]
    enabled: bool,
}

async fn create_site_handler(
    State(state): State<AppState>,
    Json(payload): Json<CreateSiteRequest>,
) -> Response<Body> {
    let site = SiteRoute {
        id: payload.id.unwrap_or_default(),
        name: payload.name,
        host: payload.host,
        upstream_url: payload.upstream_url,
        upstream_urls: payload.upstream_urls,
        mode: payload.mode,
        block_threshold: payload.block_threshold,
        preserve_host: payload.preserve_host,
        enabled: payload.enabled,
    };

    match state.sites.upsert(site) {
        Ok(saved) => {
            state
                .upstreams
                .ensure_registered(&saved.effective_upstreams());
            if let Some(store) = &state.storage {
                if let Err(err) = store.upsert_site(&saved) {
                    warn!(error = %err, site_id = %saved.id, "Failed persisting site route to SQLite");
                }
            }
            info!(
                site_id = %saved.id,
                host = %saved.host,
                upstream = %saved.upstream_url,
                backends = saved.effective_upstreams().len(),
                "Saved virtual-host site route"
            );
            (StatusCode::CREATED, Json(saved)).into_response()
        }
        Err(err) => (StatusCode::BAD_REQUEST, Json(json!({ "error": err }))).into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct PatchSiteRequest {
    enabled: bool,
}

async fn patch_site_handler(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    Json(payload): Json<PatchSiteRequest>,
) -> Response<Body> {
    match state.sites.set_enabled(&id, payload.enabled) {
        Ok(updated) => {
            if let Some(store) = &state.storage {
                if let Err(err) = store.upsert_site(&updated) {
                    warn!(error = %err, site_id = %updated.id, "Failed updating site route in SQLite");
                }
            }
            (StatusCode::OK, Json(updated)).into_response()
        }
        Err(err) => (StatusCode::NOT_FOUND, Json(json!({ "error": err }))).into_response(),
    }
}

async fn delete_site_handler(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
) -> Response<Body> {
    if !state.sites.delete(&id) {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("site '{id}' not found") })),
        )
            .into_response();
    }
    if let Some(store) = &state.storage {
        if let Err(err) = store.delete_site(&id) {
            warn!(error = %err, site_id = %id, "Failed deleting site route from SQLite");
        }
    }
    info!(site_id = %id, "Deleted virtual-host site route");
    (StatusCode::OK, Json(json!({ "deleted": true, "id": id }))).into_response()
}

async fn ai_intel_handler(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.engine.ai_intel_snapshot(50))
}

async fn reset_ip_behavior_handler(
    State(state): State<AppState>,
    AxumPath(ip_raw): AxumPath<String>,
) -> Response<Body> {
    let ip: IpAddr = match ip_raw.trim().parse() {
        Ok(addr) => addr,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("invalid IP address '{ip_raw}'") })),
            )
                .into_response();
        }
    };

    let reset = state.engine.reset_ip_behavior(ip);
    info!(client_ip = %ip, reset, "Cleared behavioral AI risk profile for IP");
    (
        StatusCode::OK,
        Json(json!({
            "reset": reset,
            "ip": ip.to_string(),
            "ai_intel": state.engine.ai_intel_snapshot(25),
        })),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
struct DryRunInspectPayload {
    method: Option<String>,
    host: Option<String>,
    path: String,
    query: Option<String>,
    user_agent: Option<String>,
    body: Option<String>,
}

async fn dry_run_inspect_handler(
    State(state): State<AppState>,
    Json(payload): Json<DryRunInspectPayload>,
) -> impl IntoResponse {
    let mut headers = HashMap::new();
    if let Some(ua) = payload.user_agent {
        if !ua.trim().is_empty() {
            headers.insert("user-agent".to_string(), ua);
        }
    }
    if let Some(ref host) = payload.host {
        if !host.trim().is_empty() {
            headers.insert("host".to_string(), host.trim().to_string());
        }
    }

    let resolved = state.sites.resolve(payload.host.as_deref());
    let policy_override = resolved
        .site
        .as_ref()
        .map(|s| s.effective_policy(&state.engine.policy()));

    let req = InspectionRequest::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        payload.method.unwrap_or_else(|| "GET".to_string()),
        payload.path,
        payload.query,
        headers,
        payload.body.unwrap_or_default(),
    );
    let verdict = state
        .engine
        .inspect_with_policy(&req, policy_override, false)
        .await;
    Json(verdict)
}

async fn proxy_handler(State(state): State<AppState>, req: Request) -> Response<Body> {
    let trusted = state.trusted_proxies_snapshot();
    let client_ip = extract_client_ip(&req, &trusted);
    let request_host = extract_request_host(&req);
    let resolved = state.sites.resolve(request_host.as_deref());
    let site_label = resolved.site_label().to_string();
    let method_str = req.method().as_str().to_string();
    let path_str = req.uri().path().to_string();
    let query_opt = req.uri().query().map(ToString::to_string);

    // 1. Runtime IP access control (blocklist / allowlist)
    let acl_decision = state.access_control.check(client_ip);
    if acl_decision == IpAccessDecision::BlocklistDeny {
        let req_id = Uuid::new_v4().to_string();
        state.metrics.record_ip_blocked();
        state.record_event(SecurityEvent::synthetic(
            req_id.clone(),
            client_ip,
            method_str,
            path_str,
            query_opt,
            Decision::Block,
            "Client IP matched runtime blocklist",
        ));
        warn!(request_id = %req_id, client_ip = %client_ip, site = %site_label, "Blocked request from blocklisted IP");
        let mut resp = (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": "ip_blocklisted",
                "request_id": req_id,
                "site": site_label,
                "message": "Client IP is explicitly blocked by NeuraWAF",
            })),
        )
            .into_response();
        attach_waf_headers(resp.headers_mut(), &req_id, "block", &site_label);
        return resp;
    }

    // 2. Sliding-window per-path and global per-IP rate limiting (bypassed for allowlisted IPs)
    if acl_decision != IpAccessDecision::AllowlistBypass {
        if let Some((matched_rule, path_status)) =
            state
                .path_rate_limiter
                .check(client_ip, &method_str, &path_str)
        {
            if !path_status.allowed {
                let req_id = Uuid::new_v4().to_string();
                state.metrics.record_rate_limited();
                state.record_event(SecurityEvent::synthetic(
                    req_id.clone(),
                    client_ip,
                    method_str,
                    path_str,
                    query_opt,
                    Decision::RateLimited,
                    format!(
                        "Per-path rate limit '{}' ({}) exceeded (retry after {}s)",
                        matched_rule.name, matched_rule.id, path_status.retry_after_secs
                    ),
                ));
                warn!(
                    client_ip = %client_ip,
                    site = %site_label,
                    rule_id = %matched_rule.id,
                    retry_after = path_status.retry_after_secs,
                    "Per-path rate limit exceeded"
                );
                let mut resp = (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(json!({
                        "error": "path_rate_limit_exceeded",
                        "request_id": req_id,
                        "site": site_label,
                        "rule_id": matched_rule.id,
                        "rule_name": matched_rule.name,
                        "message": "Too many requests to this endpoint from this client IP",
                        "retry_after_secs": path_status.retry_after_secs,
                    })),
                )
                    .into_response();
                if let Ok(val) = HeaderValue::from_str(&path_status.retry_after_secs.to_string()) {
                    resp.headers_mut().insert(header::RETRY_AFTER, val);
                }
                if let Ok(val) = HeaderValue::from_str(&matched_rule.id) {
                    resp.headers_mut()
                        .insert(HeaderName::from_static("x-neurawaf-ratelimit-rule"), val);
                }
                attach_waf_headers(resp.headers_mut(), &req_id, "rate_limited", &site_label);
                return resp;
            }
        }

        let rate_status = state.rate_limiter.check(client_ip);
        if !rate_status.allowed {
            let req_id = Uuid::new_v4().to_string();
            state.metrics.record_rate_limited();
            state.record_event(SecurityEvent::synthetic(
                req_id.clone(),
                client_ip,
                method_str,
                path_str,
                query_opt,
                Decision::RateLimited,
                format!(
                    "Per-IP rate limit exceeded (retry after {}s)",
                    rate_status.retry_after_secs
                ),
            ));
            warn!(client_ip = %client_ip, site = %site_label, retry_after = rate_status.retry_after_secs, "Rate limit exceeded");
            let mut resp = (
                StatusCode::TOO_MANY_REQUESTS,
                Json(json!({
                    "error": "rate_limit_exceeded",
                    "request_id": req_id,
                    "site": site_label,
                    "message": "Too many requests from this client IP",
                    "retry_after_secs": rate_status.retry_after_secs,
                })),
            )
                .into_response();
            if let Ok(val) = HeaderValue::from_str(&rate_status.retry_after_secs.to_string()) {
                resp.headers_mut().insert(header::RETRY_AFTER, val);
            }
            attach_waf_headers(resp.headers_mut(), &req_id, "rate_limited", &site_label);
            return resp;
        }
    }

    // 3. Extract inspectable HTTP metadata and bounded body
    let (parts, body) = req.into_parts();
    let max_body = state.config.server.max_body_bytes;
    let body_bytes = match to_bytes(body, max_body).await {
        Ok(b) => b,
        Err(err) => {
            warn!(client_ip = %client_ip, site = %site_label, error = %err, "Request body exceeded configured limit");
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(json!({
                    "error": "payload_too_large",
                    "max_body_bytes": max_body,
                })),
            )
                .into_response();
        }
    };

    let (request_id, decision_label) = if acl_decision == IpAccessDecision::AllowlistBypass {
        let req_id = Uuid::new_v4().to_string();
        state.metrics.record_ip_allowed();
        state.record_event(SecurityEvent::synthetic(
            req_id.clone(),
            client_ip,
            parts.method.as_str().to_string(),
            parts.uri.path().to_string(),
            parts.uri.query().map(ToString::to_string),
            Decision::Allow,
            "Bypassed inspection via IP allowlist",
        ));
        (req_id, "allow")
    } else {
        let headers_map: HashMap<String, String> = parts
            .headers
            .iter()
            .filter_map(|(k, v)| {
                v.to_str()
                    .ok()
                    .map(|val| (k.as_str().to_ascii_lowercase(), val.to_string()))
            })
            .collect();

        let body_str = String::from_utf8_lossy(&body_bytes).into_owned();
        let inspection_req = InspectionRequest::new(
            client_ip,
            parts.method.as_str(),
            parts.uri.path(),
            parts.uri.query().map(ToString::to_string),
            headers_map,
            body_str,
        );

        let effective_policy = resolved
            .site
            .as_ref()
            .map(|s| s.effective_policy(&state.engine.policy()));
        let effective_threshold = effective_policy
            .as_ref()
            .map(|p| p.block_threshold)
            .unwrap_or_else(|| state.engine.policy().block_threshold);

        // 4. Hybrid rule + AI threat inspection (respecting per-site policy overrides)
        let mut verdict = state
            .engine
            .inspect_with_policy(&inspection_req, effective_policy, true)
            .await;

        // 4b. Optional interactive SHA-256 Proof-of-Work bot challenge for non-rule AI/behavioral risk
        let challenge_cfg = state.challenge.config();
        let deterministic_rule_block = verdict.rule_score >= effective_threshold
            || verdict.findings.iter().any(|f| f.severity >= 0.95);
        if challenge_cfg.enabled
            && !deterministic_rule_block
            && verdict.combined_score >= challenge_cfg.min_score
        {
            if state
                .challenge
                .has_valid_clearance(&parts.headers, client_ip)
            {
                if verdict.decision == Decision::Block {
                    verdict.decision = Decision::Allow;
                }
            } else {
                verdict.decision = Decision::Challenged;
            }
        }

        state.metrics.record_verdict(&verdict);
        state.record_event(SecurityEvent::from_verdict(&inspection_req, &verdict));

        match verdict.decision {
            Decision::Challenged => {
                let issued = state.challenge.issue_challenge(client_ip);
                let redirect_target = parts
                    .uri
                    .path_and_query()
                    .map(|pq| pq.as_str())
                    .unwrap_or("/");
                let html = state.challenge.render_challenge_html(
                    &issued,
                    redirect_target,
                    &verdict.request_id,
                );
                warn!(
                    request_id = %verdict.request_id,
                    client_ip = %client_ip,
                    site = %site_label,
                    combined_score = verdict.combined_score,
                    difficulty_bits = issued.difficulty_bits,
                    "Issued SHA-256 Proof-of-Work bot challenge"
                );
                let mut resp = (
                    StatusCode::FORBIDDEN,
                    [
                        (header::CONTENT_TYPE, "text/html; charset=utf-8"),
                        (header::CACHE_CONTROL, "no-store"),
                    ],
                    html,
                )
                    .into_response();
                if let Ok(tok) = HeaderValue::from_str(&issued.token) {
                    resp.headers_mut()
                        .insert(HeaderName::from_static("x-neurawaf-challenge-token"), tok);
                }
                if let Ok(diff) = HeaderValue::from_str(&issued.difficulty_bits.to_string()) {
                    resp.headers_mut().insert(
                        HeaderName::from_static("x-neurawaf-challenge-difficulty"),
                        diff,
                    );
                }
                attach_waf_headers(
                    resp.headers_mut(),
                    &verdict.request_id,
                    "challenged",
                    &site_label,
                );
                return resp;
            }
            Decision::Block => {
                warn!(
                    request_id = %verdict.request_id,
                    client_ip = %client_ip,
                    site = %site_label,
                    method = %parts.method,
                    path = %parts.uri.path(),
                    combined_score = verdict.combined_score,
                    rule_score = verdict.rule_score,
                    ai_score = verdict.ai_score,
                    findings = verdict.findings.len(),
                    "Blocked malicious request"
                );

                let mut resp = (
                    StatusCode::FORBIDDEN,
                    Json(json!({
                        "error": "blocked_by_neurawaf",
                        "request_id": verdict.request_id,
                        "site": site_label,
                        "score": verdict.combined_score,
                        "rule_score": verdict.rule_score,
                        "ai_score": verdict.ai_score,
                        "findings": verdict.findings,
                        "ai_reasoning": verdict.ai_assessment.reasoning,
                    })),
                )
                    .into_response();
                attach_waf_headers(
                    resp.headers_mut(),
                    &verdict.request_id,
                    "block",
                    &site_label,
                );
                return resp;
            }
            Decision::MonitorFlag => {
                warn!(
                    request_id = %verdict.request_id,
                    client_ip = %client_ip,
                    site = %site_label,
                    method = %parts.method,
                    path = %parts.uri.path(),
                    combined_score = verdict.combined_score,
                    "Monitor mode flagged suspicious request (allowed through)"
                );
                (verdict.request_id, "monitor_flag")
            }
            Decision::Allow | Decision::RateLimited => {
                info!(
                    request_id = %verdict.request_id,
                    client_ip = %client_ip,
                    site = %site_label,
                    method = %parts.method,
                    path = %parts.uri.path(),
                    combined_score = verdict.combined_score,
                    latency_us = verdict.latency_us,
                    "Allowed request"
                );
                (verdict.request_id, "allow")
            }
        }
    };

    // 5. Forward approved request across load-balanced upstream pool with automatic failover
    let path_and_query = parts
        .uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let reqwest_method = reqwest::Method::from_bytes(parts.method.as_str().as_bytes())
        .unwrap_or(reqwest::Method::GET);

    let ordered_backends = state.upstreams.select_ordered(&resolved.upstream_urls);
    let immediate_trip = ordered_backends.len() > 1;
    let mut selected_upstream: Option<(String, reqwest::Response)> = None;
    let mut last_error: Option<(String, String)> = None;

    for backend in &ordered_backends {
        let upstream_base = backend.trim_end_matches('/');
        let target_url = format!("{upstream_base}{path_and_query}");
        let mut outbound = state
            .http_client
            .request(reqwest_method.clone(), &target_url);

        for (name, value) in &parts.headers {
            let is_host = name.as_str().eq_ignore_ascii_case("host");
            if !is_hop_by_hop(name.as_str()) && (!is_host || resolved.preserve_host) {
                outbound = outbound.header(name.as_str(), value.as_bytes());
            }
        }
        outbound = outbound
            .header("x-neurawaf-request-id", &request_id)
            .header("x-neurawaf-site", &site_label)
            .header("x-forwarded-for", client_ip.to_string())
            .body(body_bytes.clone());

        let started = Instant::now();
        match outbound.send().await {
            Ok(resp) => {
                let elapsed_ms = started.elapsed().as_millis() as u64;
                state.upstreams.record_success(upstream_base, elapsed_ms);
                selected_upstream = Some((upstream_base.to_string(), resp));
                break;
            }
            Err(err) => {
                let err_msg = err.to_string();
                state
                    .upstreams
                    .record_failure(upstream_base, &err_msg, immediate_trip);
                warn!(
                    request_id = %request_id,
                    site = %site_label,
                    target_url = %target_url,
                    error = %err_msg,
                    "Upstream backend attempt failed; trying next healthy node if available"
                );
                last_error = Some((target_url, err_msg));
            }
        }
    }

    let (chosen_backend, upstream_resp) = match selected_upstream {
        Some(pair) => pair,
        None => {
            state.metrics.record_upstream_error();
            let (target_url, err_msg) = last_error.unwrap_or_else(|| {
                (
                    "none".to_string(),
                    "no upstream backends configured".to_string(),
                )
            });
            error!(
                request_id = %request_id,
                site = %site_label,
                target_url = %target_url,
                error = %err_msg,
                "All upstream backends failed for request"
            );
            let mut resp = (
                StatusCode::BAD_GATEWAY,
                Json(json!({
                    "error": "upstream_unreachable",
                    "request_id": request_id,
                    "site": site_label,
                })),
            )
                .into_response();
            attach_waf_headers(
                resp.headers_mut(),
                &request_id,
                "upstream_error",
                &site_label,
            );
            return resp;
        }
    };

    let status = StatusCode::from_u16(upstream_resp.status().as_u16())
        .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let upstream_headers = upstream_resp.headers().clone();
    let resp_bytes = match upstream_resp.bytes().await {
        Ok(b) => b,
        Err(err) => {
            state.metrics.record_upstream_error();
            error!(request_id = %request_id, site = %site_label, error = %err, "Failed reading upstream body");
            return (
                StatusCode::BAD_GATEWAY,
                Json(json!({
                    "error": "upstream_body_error",
                    "request_id": request_id,
                })),
            )
                .into_response();
        }
    };

    let content_type_opt = upstream_headers
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok());

    let mut final_body_bytes = resp_bytes.to_vec();
    let mut body_was_redacted = false;
    let mut dlp_header_status: Option<&'static str> = None;
    let mut dlp_header_findings: Option<String> = None;

    if let Some(outcome) = state.dlp.inspect(content_type_opt, &final_body_bytes) {
        state.metrics.record_dlp(outcome.action);
        let categories_csv = outcome.findings.join(",");
        dlp_header_findings = Some(categories_csv.clone());

        let event_decision = match outcome.action {
            DlpAction::Block => Decision::Block,
            DlpAction::Redact | DlpAction::Monitor => Decision::MonitorFlag,
        };
        let action_word = match outcome.action {
            DlpAction::Redact => "redacted",
            DlpAction::Block => "blocked",
            DlpAction::Monitor => "monitored",
        };
        dlp_header_status = Some(action_word);

        warn!(
            request_id = %request_id,
            site = %site_label,
            action = action_word,
            matches = outcome.match_count,
            categories = %categories_csv,
            "Outbound Response DLP detected sensitive data in upstream response"
        );
        state.record_event(SecurityEvent::synthetic(
            format!("{request_id}-dlp"),
            client_ip,
            method_str,
            path_str,
            query_opt,
            event_decision,
            format!(
                "Outbound DLP {} {} sensitive finding(s): {}",
                action_word, outcome.match_count, categories_csv
            ),
        ));

        match outcome.action {
            DlpAction::Block => {
                let mut resp = (
                    StatusCode::BAD_GATEWAY,
                    Json(json!({
                        "error": "dlp_blocked_by_neurawaf",
                        "request_id": request_id,
                        "site": site_label,
                        "categories": outcome.findings,
                        "message": "Upstream response blocked due to sensitive data leak detection",
                    })),
                )
                    .into_response();
                let sec_headers = state.security_headers_snapshot();
                if sec_headers.enabled {
                    apply_security_headers(resp.headers_mut(), &sec_headers);
                }
                attach_waf_headers(resp.headers_mut(), &request_id, "dlp_block", &site_label);
                resp.headers_mut().insert(
                    HeaderName::from_static("x-neurawaf-dlp"),
                    HeaderValue::from_static("blocked"),
                );
                if let Ok(val) = HeaderValue::from_str(&categories_csv) {
                    resp.headers_mut()
                        .insert(HeaderName::from_static("x-neurawaf-dlp-findings"), val);
                }
                return resp;
            }
            DlpAction::Redact => {
                if let Some(redacted) = outcome.redacted_body {
                    final_body_bytes = redacted;
                    body_was_redacted = true;
                }
            }
            DlpAction::Monitor => {}
        }
    }

    let mut response = Response::builder()
        .status(status)
        .body(Body::from(final_body_bytes))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());

    let sec_headers = state.security_headers_snapshot();

    for (name, value) in &upstream_headers {
        let lower = name.as_str().to_ascii_lowercase();
        if is_hop_by_hop(&lower) {
            continue;
        }
        if body_was_redacted && lower == "content-length" {
            continue;
        }
        if sec_headers.enabled
            && sec_headers.strip_server_headers
            && matches!(lower.as_str(), "server" | "x-powered-by")
        {
            continue;
        }
        if let (Ok(h_name), Ok(h_val)) = (
            HeaderName::from_bytes(name.as_str().as_bytes()),
            HeaderValue::from_bytes(value.as_bytes()),
        ) {
            response.headers_mut().append(h_name, h_val);
        }
    }

    if sec_headers.enabled {
        apply_security_headers(response.headers_mut(), &sec_headers);
    }

    attach_waf_headers(
        response.headers_mut(),
        &request_id,
        decision_label,
        &site_label,
    );
    if let Ok(up_val) = HeaderValue::from_str(&chosen_backend) {
        response
            .headers_mut()
            .insert(HeaderName::from_static("x-neurawaf-upstream"), up_val);
    }
    if let Some(dlp_status) = dlp_header_status {
        response.headers_mut().insert(
            HeaderName::from_static("x-neurawaf-dlp"),
            HeaderValue::from_static(dlp_status),
        );
    }
    if let Some(findings_csv) = dlp_header_findings {
        if let Ok(val) = HeaderValue::from_str(&findings_csv) {
            response
                .headers_mut()
                .insert(HeaderName::from_static("x-neurawaf-dlp-findings"), val);
        }
    }
    response
}

fn apply_security_headers(headers: &mut axum::http::HeaderMap, cfg: &SecurityHeadersConfig) {
    let pairs: [(&'static str, &Option<String>); 6] = [
        ("x-content-type-options", &cfg.x_content_type_options),
        ("x-frame-options", &cfg.x_frame_options),
        ("referrer-policy", &cfg.referrer_policy),
        ("strict-transport-security", &cfg.hsts),
        ("content-security-policy", &cfg.content_security_policy),
        ("permissions-policy", &cfg.permissions_policy),
    ];

    for (name, val_opt) in pairs {
        if let Some(raw) = val_opt {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                if let Ok(h_val) = HeaderValue::from_str(trimmed) {
                    headers.insert(HeaderName::from_static(name), h_val);
                }
            }
        }
    }
}

fn extract_request_host(req: &Request) -> Option<String> {
    if let Some(host_val) = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
    {
        let trimmed = host_val.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    req.uri().host().map(ToString::to_string)
}

/// Resolves the true client IP address with anti-spoofing trusted-proxy validation.
///
/// Only trusts `X-Forwarded-For` when the direct TCP peer belongs to `trusted_proxies`.
/// When trusted, walks the XFF chain right-to-left skipping trusted proxy hops and returns
/// the first untrusted client IP, preventing spoofed leftmost XFF entries from bypassing controls.
fn extract_client_ip(req: &Request, trusted_proxies: &[IpEntry]) -> IpAddr {
    let peer_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(addr)| addr.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));

    let xff_raw = req
        .headers()
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok());

    resolve_client_ip(peer_ip, xff_raw, trusted_proxies)
}

fn resolve_client_ip(
    peer_ip: IpAddr,
    xff_raw: Option<&str>,
    trusted_proxies: &[IpEntry],
) -> IpAddr {
    let peer_is_trusted = trusted_proxies.iter().any(|net| net.contains(peer_ip));
    if !peer_is_trusted {
        return peer_ip;
    }

    let Some(xff) = xff_raw else {
        return peer_ip;
    };

    let hops: Vec<IpAddr> = xff
        .split(',')
        .filter_map(|part| part.trim().parse::<IpAddr>().ok())
        .collect();

    if hops.is_empty() {
        return peer_ip;
    }

    for &ip in hops.iter().rev() {
        if !trusted_proxies.iter().any(|net| net.contains(ip)) {
            return ip;
        }
    }

    hops[0]
}

fn attach_waf_headers(
    headers: &mut axum::http::HeaderMap,
    request_id: &str,
    decision: &str,
    site: &str,
) {
    if let Ok(id_val) = HeaderValue::from_str(request_id) {
        headers.insert(HeaderName::from_static("x-neurawaf-request-id"), id_val);
    }
    if let Ok(dec_val) = HeaderValue::from_str(decision) {
        headers.insert(HeaderName::from_static("x-neurawaf-decision"), dec_val);
    }
    if let Ok(site_val) = HeaderValue::from_str(site) {
        headers.insert(HeaderName::from_static("x-neurawaf-site"), site_val);
    }
}

fn is_hop_by_hop(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailers"
            | "transfer-encoding"
            | "upgrade"
            | "content-length"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_client_ip_preventing_xff_spoofing() {
        let trusted = vec![
            IpEntry::parse("127.0.0.1/32").unwrap(),
            IpEntry::parse("10.0.0.0/8").unwrap(),
        ];

        // Untrusted direct internet peer cannot spoof X-Forwarded-For
        let direct_attacker: IpAddr = "198.51.100.77".parse().unwrap();
        assert_eq!(
            resolve_client_ip(direct_attacker, Some("1.2.3.4"), &trusted),
            direct_attacker
        );

        // Empty trusted_proxies ignores XFF even on loopback
        assert_eq!(
            resolve_client_ip(IpAddr::V4(Ipv4Addr::LOCALHOST), Some("203.0.113.5"), &[]),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );

        // Multi-hop chain: attacker spoofed 1.2.3.4, real client is 203.0.113.55,
        // internal LB is 10.1.2.3 -> right-to-left resolves 203.0.113.55
        let lb_peer: IpAddr = "10.0.0.5".parse().unwrap();
        assert_eq!(
            resolve_client_ip(lb_peer, Some("1.2.3.4, 203.0.113.55, 10.1.2.3"), &trusted),
            "203.0.113.55".parse::<IpAddr>().unwrap()
        );
    }
}
