use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::net::IpEntry;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read configuration file '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse TOML configuration: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("invalid configuration: {0}")]
    Validation(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct WafConfig {
    pub server: ServerConfig,
    pub policy: PolicyConfig,
    pub ai: AiConfig,
    pub rate_limit: RateLimitConfig,
    pub auth: AuthConfig,
    pub storage: StorageConfig,
    pub tls: TlsConfig,
    pub alerts: AlertsConfig,
    pub security_headers: SecurityHeadersConfig,
    pub challenge: ChallengeConfig,
    pub dlp: DlpConfig,
    /// Optional per-path / per-method rate limit rules overriding or tightening the global IP budget.
    pub path_rate_limits: Vec<PathRateLimitRule>,
    /// Optional multi-host virtual-host routing rules with per-site WAF policy overrides.
    pub sites: Vec<SiteRoute>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    pub listen_addr: String,
    pub upstream_url: String,
    /// Optional pool of multiple upstream backend URLs for round-robin load balancing & failover.
    /// When empty, `upstream_url` is used as a single-node backend.
    pub upstream_urls: Vec<String>,
    /// Optional active HTTP health-check probe path (e.g. `"/health"`). Disabled when `None`.
    pub health_check_path: Option<String>,
    /// Active health-check probe interval in seconds (default 15s).
    pub health_check_interval_secs: u64,
    pub max_body_bytes: usize,
    pub upstream_timeout_secs: u64,
    /// Trusted upstream proxy IPs/CIDRs permitted to supply `X-Forwarded-For` headers.
    /// Connections from untrusted peers ignore `X-Forwarded-For` to prevent IP spoofing.
    pub trusted_proxies: Vec<String>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen_addr: "0.0.0.0:8080".to_string(),
            upstream_url: "http://127.0.0.1:3000".to_string(),
            upstream_urls: Vec::new(),
            health_check_path: None,
            health_check_interval_secs: 15,
            max_body_bytes: 1024 * 1024, // 1 MiB
            upstream_timeout_secs: 30,
            trusted_proxies: vec!["127.0.0.1/32".to_string(), "::1/128".to_string()],
        }
    }
}

impl ServerConfig {
    /// Returns the normalized list of default upstream backend URLs (multi-backend pool or single fallback).
    pub fn effective_upstreams(&self) -> Vec<String> {
        normalize_upstream_pool(&self.upstream_urls, &self.upstream_url)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum WafMode {
    #[default]
    Block,
    Monitor,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyConfig {
    pub mode: WafMode,
    pub block_threshold: f32,
    pub rule_weight: f32,
    pub ai_weight: f32,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            mode: WafMode::Block,
            block_threshold: 0.65,
            rule_weight: 0.65,
            ai_weight: 0.35,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AiProvider {
    #[default]
    LocalStatistical,
    OpenAiCompatible,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AiConfig {
    pub provider: AiProvider,
    pub escalation_threshold: f32,
    pub timeout_ms: u64,
    pub endpoint: Option<String>,
    pub model: Option<String>,
    pub api_key_env: String,
    /// Track per-IP rolling behavioral patterns, scan breadth, and cross-request offense memory.
    pub behavioral_profiling: bool,
    /// Learn per-endpoint streaming payload size and Shannon entropy baselines from clean traffic.
    pub adaptive_baseline: bool,
    /// Enable built-in OWASP LLM01 prompt-injection and jailbreak guardrail signatures.
    pub prompt_injection_guard: bool,
}

impl Default for AiConfig {
    fn default() -> Self {
        Self {
            provider: AiProvider::LocalStatistical,
            escalation_threshold: 0.25,
            timeout_ms: 2500,
            endpoint: None,
            model: None,
            api_key_env: "NEURAWAF_AI_API_KEY".to_string(),
            behavioral_profiling: true,
            adaptive_baseline: true,
            prompt_injection_guard: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RateLimitConfig {
    pub enabled: bool,
    pub requests_per_window: u32,
    pub window_secs: u64,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            requests_per_window: 120,
            window_secs: 60,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AuthConfig {
    /// Protects `/__neurawaf/metrics` and `/__neurawaf/api/*` endpoints.
    pub enabled: bool,
    /// Admin username for Web Control Panel login and HTTP Basic auth.
    pub username: String,
    /// Optional password directly in config (prefer `password_env` in production).
    pub password: Option<String>,
    /// Environment variable name holding the admin password.
    pub password_env: String,
    /// Optional static Bearer API token directly in config (prefer `api_token_env`).
    pub api_token: Option<String>,
    /// Environment variable name holding a static Bearer API token for automation.
    pub api_token_env: String,
    /// Session cookie lifetime in seconds.
    pub session_ttl_secs: u64,
    /// Set `Secure` attribute on session cookies (enable behind HTTPS/TLS).
    pub secure_cookie: bool,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            username: "admin".to_string(),
            password: None,
            password_env: "NEURAWAF_ADMIN_PASSWORD".to_string(),
            api_token: None,
            api_token_env: "NEURAWAF_API_TOKEN".to_string(),
            session_ttl_secs: 8 * 60 * 60, // 8 hours
            secure_cookie: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct StorageConfig {
    /// Persist policy, IP lists, custom rules, and security events to SQLite.
    pub enabled: bool,
    /// SQLite database file path (or ":memory:" for ephemeral in-memory SQLite).
    pub path: String,
    /// Maximum number of historical security events retained in SQLite.
    pub max_events: usize,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            path: "neurawaf.db".to_string(),
            max_events: 10_000,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct TlsConfig {
    /// Enable native HTTPS/TLS termination using rustls.
    pub enabled: bool,
    /// Path to PEM-encoded certificate chain file.
    pub cert_path: Option<String>,
    /// Path to PEM-encoded private key file (PKCS#8, RSA, or EC).
    pub key_path: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AlertFormat {
    #[default]
    Generic,
    Slack,
    Discord,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AlertsConfig {
    /// Enable asynchronous webhook alerting for detected threats.
    pub enabled: bool,
    /// Payload format: "generic", "slack", or "discord".
    pub format: AlertFormat,
    /// Direct webhook URL (or leave empty and provide via `webhook_url_env`).
    pub webhook_url: Option<String>,
    /// Environment variable name holding the webhook URL.
    pub webhook_url_env: String,
    /// Minimum combined threat score (0.0 - 1.0) required to fire an alert.
    pub min_score: f32,
    /// Per-(IP, path) cooldown window in seconds to suppress alert storms.
    pub cooldown_secs: u64,
    /// Whether to also emit webhook alerts when a client hits the IP rate limiter.
    pub alert_on_rate_limit: bool,
}

impl Default for AlertsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            format: AlertFormat::Generic,
            webhook_url: None,
            webhook_url_env: "NEURAWAF_WEBHOOK_URL".to_string(),
            min_score: 0.70,
            cooldown_secs: 60,
            alert_on_rate_limit: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SiteRoute {
    /// Unique identifier for this site route (auto-generated if omitted).
    pub id: String,
    /// Human-readable display name (e.g. "Public API", "Marketing Site").
    pub name: String,
    /// Hostname or wildcard pattern matched against HTTP `Host` / `:authority` (e.g. `api.example.com`, `*.app.example.com`).
    pub host: String,
    /// Target upstream origin URL (e.g. `http://127.0.0.1:4001`).
    pub upstream_url: String,
    /// Optional multi-backend upstream pool for round-robin load balancing & automatic failover.
    pub upstream_urls: Vec<String>,
    /// Optional per-site enforcement mode override; inherits global policy mode when omitted.
    pub mode: Option<WafMode>,
    /// Optional per-site block threshold override (0.0 - 1.0); inherits global threshold when omitted.
    pub block_threshold: Option<f32>,
    /// Forward the original client `Host` header to the upstream backend.
    pub preserve_host: bool,
    /// Whether this virtual-host route is active.
    pub enabled: bool,
}

impl Default for SiteRoute {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            host: String::new(),
            upstream_url: String::new(),
            upstream_urls: Vec::new(),
            mode: None,
            block_threshold: None,
            preserve_host: true,
            enabled: true,
        }
    }
}

impl SiteRoute {
    /// Returns the normalized upstream backend pool for this site.
    pub fn effective_upstreams(&self) -> Vec<String> {
        normalize_upstream_pool(&self.upstream_urls, &self.upstream_url)
    }

    /// Validates this site route's hostname, upstream URLs, and optional policy overrides.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let host = normalize_host(&self.host);
        if host.is_empty() || host == "*" || host == "*." {
            return Err(ConfigError::Validation(
                "site.host must be a valid hostname or wildcard pattern (e.g. api.example.com or *.example.com)"
                    .to_string(),
            ));
        }
        if let Some(suffix) = host.strip_prefix("*.") {
            if suffix.is_empty() || suffix.contains('*') || suffix.starts_with('.') {
                return Err(ConfigError::Validation(format!(
                    "invalid wildcard site.host '{}'",
                    self.host
                )));
            }
        } else if host.contains('*') {
            return Err(ConfigError::Validation(format!(
                "wildcard '*' is only allowed as a leading '*.domain' prefix in site.host '{}'",
                self.host
            )));
        }
        let upstreams = self.effective_upstreams();
        if upstreams.is_empty() {
            return Err(ConfigError::Validation(
                "site must specify at least one upstream_url or upstream_urls entry".to_string(),
            ));
        }
        for upstream in &upstreams {
            if !upstream.starts_with("http://") && !upstream.starts_with("https://") {
                return Err(ConfigError::Validation(format!(
                    "site upstream URL '{upstream}' must start with http:// or https://"
                )));
            }
        }
        if let Some(th) = self.block_threshold {
            if !(0.0..=1.0).contains(&th) {
                return Err(ConfigError::Validation(
                    "site.block_threshold must be between 0.0 and 1.0".to_string(),
                ));
            }
        }
        Ok(())
    }

    /// Computes the effective WAF policy for this site by overlaying site overrides onto `global`.
    pub fn effective_policy(&self, global: &PolicyConfig) -> PolicyConfig {
        let mut effective = global.clone();
        if let Some(mode) = self.mode {
            effective.mode = mode;
        }
        if let Some(th) = self.block_threshold {
            effective.block_threshold = th;
        }
        effective
    }

    /// Returns a specificity rank if this site matches `normalized_host`.
    /// Exact matches return `(2, len)` and wildcard `*.suffix` matches return `(1, suffix.len())`.
    pub fn match_specificity(&self, normalized_host: &str) -> Option<(u8, usize)> {
        if !self.enabled || normalized_host.is_empty() {
            return None;
        }
        let pattern = normalize_host(&self.host);
        if pattern == normalized_host {
            return Some((2, pattern.len()));
        }
        if let Some(suffix) = pattern.strip_prefix("*.") {
            if normalized_host.len() > suffix.len() + 1
                && normalized_host.ends_with(suffix)
                && normalized_host.as_bytes()[normalized_host.len() - suffix.len() - 1] == b'.'
            {
                return Some((1, suffix.len()));
            }
        }
        None
    }
}

pub(crate) fn normalize_upstream_pool(pool: &[String], fallback: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw in pool {
        let cleaned = raw.trim().trim_end_matches('/').to_string();
        if !cleaned.is_empty() && !out.contains(&cleaned) {
            out.push(cleaned);
        }
    }
    if out.is_empty() {
        let cleaned = fallback.trim().trim_end_matches('/').to_string();
        if !cleaned.is_empty() {
            out.push(cleaned);
        }
    }
    out
}

/// Normalizes an HTTP `Host` header or site pattern by stripping whitespace, optional `:port`,
/// trailing dot, and lowercasing ASCII characters.
pub fn normalize_host(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let without_port = if let Some(rest) = trimmed.strip_prefix('[') {
        match rest.split_once(']') {
            Some((ipv6, _)) => ipv6,
            None => trimmed,
        }
    } else if let Some((host, port)) = trimmed.rsplit_once(':') {
        if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) {
            host
        } else {
            trimmed
        }
    } else {
        trimmed
    };

    without_port.trim_end_matches('.').to_ascii_lowercase()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SecurityHeadersConfig {
    /// Inject security hardening headers on proxied HTTP responses.
    pub enabled: bool,
    /// X-Content-Type-Options header value (e.g. `"nosniff"`).
    pub x_content_type_options: Option<String>,
    /// X-Frame-Options header value (e.g. `"DENY"` or `"SAMEORIGIN"`).
    pub x_frame_options: Option<String>,
    /// Referrer-Policy header value (e.g. `"strict-origin-when-cross-origin"`).
    pub referrer_policy: Option<String>,
    /// Strict-Transport-Security header value (e.g. `"max-age=31536000; includeSubDomains"`).
    pub hsts: Option<String>,
    /// Optional Content-Security-Policy header value.
    pub content_security_policy: Option<String>,
    /// Optional Permissions-Policy header value.
    pub permissions_policy: Option<String>,
    /// Remove upstream fingerprinting headers (`Server`, `X-Powered-By`).
    pub strip_server_headers: bool,
}

impl Default for SecurityHeadersConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            x_content_type_options: Some("nosniff".to_string()),
            x_frame_options: Some("DENY".to_string()),
            referrer_policy: Some("strict-origin-when-cross-origin".to_string()),
            hsts: Some("max-age=31536000; includeSubDomains".to_string()),
            content_security_policy: None,
            permissions_policy: Some("geolocation=(), microphone=(), camera=()".to_string()),
            strip_server_headers: true,
        }
    }
}

impl SecurityHeadersConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        for (name, val_opt) in [
            ("x_content_type_options", &self.x_content_type_options),
            ("x_frame_options", &self.x_frame_options),
            ("referrer_policy", &self.referrer_policy),
            ("hsts", &self.hsts),
            ("content_security_policy", &self.content_security_policy),
            ("permissions_policy", &self.permissions_policy),
        ] {
            if let Some(val) = val_opt {
                if val.contains('\r') || val.contains('\n') || val.contains('\0') {
                    return Err(ConfigError::Validation(format!(
                        "security_headers.{name} cannot contain CR, LF, or NUL characters"
                    )));
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ChallengeConfig {
    /// Issue a SHA-256 Proof-of-Work browser challenge for suspicious behavioral/AI requests.
    pub enabled: bool,
    /// Minimum combined threat score (0.0 - 1.0) required to trigger a PoW challenge
    /// when no deterministic OWASP/custom block rule triggered.
    pub min_score: f32,
    /// Leading zero bits required in `SHA-256(token + ":" + solution)` (range 4..=24).
    pub difficulty_bits: u8,
    /// Signed clearance cookie lifetime in seconds after solving the challenge.
    pub cookie_ttl_secs: u64,
}

impl Default for ChallengeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            min_score: 0.35,
            difficulty_bits: 16,
            cookie_ttl_secs: 1800,
        }
    }
}

impl ChallengeConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if !(0.0..=1.0).contains(&self.min_score) {
            return Err(ConfigError::Validation(
                "challenge.min_score must be between 0.0 and 1.0".to_string(),
            ));
        }
        if !(4..=24).contains(&self.difficulty_bits) {
            return Err(ConfigError::Validation(
                "challenge.difficulty_bits must be between 4 and 24".to_string(),
            ));
        }
        if self.cookie_ttl_secs == 0 {
            return Err(ConfigError::Validation(
                "challenge.cookie_ttl_secs must be greater than 0".to_string(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DlpAction {
    /// Replace sensitive spans in-place (e.g. `[REDACTED:CREDIT_CARD]`) before sending to client.
    #[default]
    Redact,
    /// Block the leaking upstream response entirely (HTTP 502) so zero sensitive bytes leave.
    Block,
    /// Forward the response untouched while logging telemetry and `x-neurawaf-dlp: monitored`.
    Monitor,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DlpConfig {
    /// Enable outbound response body inspection for accidental sensitive data leaks.
    pub enabled: bool,
    /// Action taken when sensitive data is detected in an upstream response.
    pub action: DlpAction,
    /// Maximum response payload size inspected (bytes, default 512 KiB).
    pub max_inspect_bytes: usize,
    /// Detect Luhn-validated payment card numbers (PANs).
    pub detect_credit_cards: bool,
    /// Detect cloud/API keys, tokens, and JWTs (AWS, GitHub, OpenAI/Stripe, Slack, JWT).
    pub detect_secrets: bool,
    /// Detect PEM-encoded private key blocks.
    pub detect_private_keys: bool,
    /// Detect US Social Security Numbers (SSN).
    pub detect_ssn: bool,
    /// Detect internal server stack traces and database error leaks.
    pub detect_stack_traces: bool,
}

impl Default for DlpConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            action: DlpAction::Redact,
            max_inspect_bytes: 512 * 1024,
            detect_credit_cards: true,
            detect_secrets: true,
            detect_private_keys: true,
            detect_ssn: true,
            detect_stack_traces: true,
        }
    }
}

impl DlpConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.max_inspect_bytes == 0 || self.max_inspect_bytes > 16 * 1024 * 1024 {
            return Err(ConfigError::Validation(
                "dlp.max_inspect_bytes must be between 1 and 16777216 bytes".to_string(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PathRateLimitRule {
    /// Unique identifier for this path rate-limit rule (auto-generated if omitted).
    pub id: String,
    /// Human-readable display name (e.g. "Login Brute-Force Guard").
    pub name: String,
    /// URL path prefix to match (e.g. `"/api/auth"` or `"/login"`). Longest prefix wins.
    pub path_prefix: String,
    /// Optional uppercase HTTP method filter (e.g. `["POST"]`). Empty matches all methods.
    pub methods: Vec<String>,
    /// Maximum requests allowed per client IP within `window_secs`.
    pub requests_per_window: u32,
    /// Sliding window duration in seconds.
    pub window_secs: u64,
    /// Whether this rule is active.
    pub enabled: bool,
}

impl Default for PathRateLimitRule {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            path_prefix: "/".to_string(),
            methods: Vec::new(),
            requests_per_window: 20,
            window_secs: 60,
            enabled: true,
        }
    }
}

impl PathRateLimitRule {
    pub fn validate(&self) -> Result<(), ConfigError> {
        let prefix = self.path_prefix.trim();
        if prefix.is_empty() || !prefix.starts_with('/') {
            return Err(ConfigError::Validation(
                "path_rate_limit.path_prefix must start with '/'".to_string(),
            ));
        }
        if self.requests_per_window == 0 {
            return Err(ConfigError::Validation(
                "path_rate_limit.requests_per_window must be greater than 0".to_string(),
            ));
        }
        if self.window_secs == 0 {
            return Err(ConfigError::Validation(
                "path_rate_limit.window_secs must be greater than 0".to_string(),
            ));
        }
        Ok(())
    }

    /// Returns `true` when this rule is enabled and matches the HTTP method and path prefix.
    pub fn matches(&self, method: &str, path: &str) -> bool {
        if !self.enabled {
            return false;
        }
        let prefix = self.path_prefix.trim();
        let path_ok = if prefix == "/" {
            true
        } else {
            let trimmed = prefix.trim_end_matches('/');
            path == trimmed
                || path.starts_with(prefix)
                || path
                    .strip_prefix(trimmed)
                    .is_some_and(|rest| rest.starts_with('/'))
        };
        if !path_ok {
            return false;
        }
        if self.methods.is_empty() {
            return true;
        }
        self.methods
            .iter()
            .any(|m| m.trim().eq_ignore_ascii_case(method))
    }
}

impl WafConfig {
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path_ref = path.as_ref();
        let raw = fs::read_to_string(path_ref).map_err(|source| ConfigError::Io {
            path: path_ref.display().to_string(),
            source,
        })?;
        let config: Self = toml::from_str(&raw)?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if !(0.0..=1.0).contains(&self.policy.block_threshold) {
            return Err(ConfigError::Validation(
                "policy.block_threshold must be between 0.0 and 1.0".to_string(),
            ));
        }
        if self.policy.rule_weight < 0.0 || self.policy.ai_weight < 0.0 {
            return Err(ConfigError::Validation(
                "policy weights must be non-negative".to_string(),
            ));
        }
        if self.policy.rule_weight == 0.0 && self.policy.ai_weight == 0.0 {
            return Err(ConfigError::Validation(
                "at least one of policy.rule_weight or policy.ai_weight must be positive"
                    .to_string(),
            ));
        }
        let default_upstreams = self.server.effective_upstreams();
        if default_upstreams.is_empty() {
            return Err(ConfigError::Validation(
                "server.upstream_url (or server.upstream_urls) cannot be empty".to_string(),
            ));
        }
        for url in &default_upstreams {
            if !url.starts_with("http://") && !url.starts_with("https://") {
                return Err(ConfigError::Validation(format!(
                    "server upstream URL '{url}' must start with http:// or https://"
                )));
            }
        }
        for raw_proxy in &self.server.trusted_proxies {
            IpEntry::parse(raw_proxy).map_err(|err| {
                ConfigError::Validation(format!("invalid server.trusted_proxies entry: {err}"))
            })?;
        }
        if self.rate_limit.enabled && self.rate_limit.window_secs == 0 {
            return Err(ConfigError::Validation(
                "rate_limit.window_secs must be greater than 0".to_string(),
            ));
        }
        if self.ai.provider == AiProvider::OpenAiCompatible
            && self.ai.endpoint.as_deref().unwrap_or("").trim().is_empty()
        {
            return Err(ConfigError::Validation(
                "ai.endpoint is required when ai.provider is openai_compatible".to_string(),
            ));
        }
        if self.auth.enabled {
            if self.auth.username.trim().is_empty() {
                return Err(ConfigError::Validation(
                    "auth.username cannot be empty when auth.enabled is true".to_string(),
                ));
            }
            if self.auth.session_ttl_secs == 0 {
                return Err(ConfigError::Validation(
                    "auth.session_ttl_secs must be greater than 0".to_string(),
                ));
            }
        }
        if self.storage.enabled && self.storage.path.trim().is_empty() {
            return Err(ConfigError::Validation(
                "storage.path cannot be empty when storage.enabled is true".to_string(),
            ));
        }
        if self.tls.enabled {
            if self
                .tls
                .cert_path
                .as_deref()
                .unwrap_or("")
                .trim()
                .is_empty()
            {
                return Err(ConfigError::Validation(
                    "tls.cert_path is required when tls.enabled is true".to_string(),
                ));
            }
            if self.tls.key_path.as_deref().unwrap_or("").trim().is_empty() {
                return Err(ConfigError::Validation(
                    "tls.key_path is required when tls.enabled is true".to_string(),
                ));
            }
        }
        if !(0.0..=1.0).contains(&self.alerts.min_score) {
            return Err(ConfigError::Validation(
                "alerts.min_score must be between 0.0 and 1.0".to_string(),
            ));
        }
        self.security_headers.validate()?;
        self.challenge.validate()?;
        self.dlp.validate()?;
        for rule in &self.path_rate_limits {
            rule.validate()?;
        }
        for site in &self.sites {
            site.validate()?;
        }
        Ok(())
    }
}
