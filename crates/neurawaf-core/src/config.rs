use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    pub listen_addr: String,
    pub upstream_url: String,
    pub max_body_bytes: usize,
    pub upstream_timeout_secs: u64,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen_addr: "0.0.0.0:8080".to_string(),
            upstream_url: "http://127.0.0.1:3000".to_string(),
            max_body_bytes: 1024 * 1024, // 1 MiB
            upstream_timeout_secs: 30,
        }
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
        if self.server.upstream_url.trim().is_empty() {
            return Err(ConfigError::Validation(
                "server.upstream_url cannot be empty".to_string(),
            ));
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
        Ok(())
    }
}
