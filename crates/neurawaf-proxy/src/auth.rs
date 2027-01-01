use std::env;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use axum::http::HeaderMap;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use dashmap::DashMap;
use neurawaf_core::config::{AuthConfig, RateLimitConfig};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::rate_limit::IpRateLimiter;

pub const SESSION_COOKIE_NAME: &str = "neurawaf_session";
const LOGIN_RATE_LIMIT_PER_MIN: u32 = 10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginError {
    InvalidCredentials,
    RateLimited { retry_after_secs: u64 },
}

#[derive(Debug, Clone)]
struct SessionRecord {
    username: String,
    expires_at: Instant,
}

/// Manages authentication for the NeuraWAF Web Control Panel and Control Plane APIs.
///
/// Supports three credential flows when `enabled` is true:
/// 1. `HttpOnly; SameSite=Strict` session cookies created via `/__neurawaf/api/auth/login`
/// 2. `Authorization: Bearer <token>` (session token or static `NEURAWAF_API_TOKEN`)
/// 3. `Authorization: Basic <base64(user:pass)>`
pub struct AuthManager {
    enabled: bool,
    username: String,
    password: String,
    generated_bootstrap_password: Option<String>,
    api_token: Option<String>,
    session_ttl: Duration,
    secure_cookie: bool,
    sessions: DashMap<String, SessionRecord>,
    login_limiter: IpRateLimiter,
}

impl AuthManager {
    pub fn from_config(config: &AuthConfig) -> Self {
        let env_password = env::var(&config.password_env)
            .ok()
            .filter(|v| !v.trim().is_empty());

        let (password, generated_bootstrap_password) = if !config.enabled {
            (String::new(), None)
        } else if let Some(explicit) = config
            .password
            .clone()
            .filter(|v| !v.trim().is_empty())
            .or(env_password)
        {
            (explicit, None)
        } else {
            let generated = generate_bootstrap_password();
            (generated.clone(), Some(generated))
        };

        let env_token = env::var(&config.api_token_env)
            .ok()
            .filter(|v| !v.trim().is_empty());
        let api_token = config
            .api_token
            .clone()
            .filter(|v| !v.trim().is_empty())
            .or(env_token);

        let login_limiter = IpRateLimiter::new(&RateLimitConfig {
            enabled: true,
            requests_per_window: LOGIN_RATE_LIMIT_PER_MIN,
            window_secs: 60,
        });

        Self {
            enabled: config.enabled,
            username: config.username.clone(),
            password,
            generated_bootstrap_password,
            api_token,
            session_ttl: Duration::from_secs(config.session_ttl_secs.max(60)),
            secure_cookie: config.secure_cookie,
            sessions: DashMap::new(),
            login_limiter,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn username(&self) -> &str {
        &self.username
    }

    /// Returns the one-time CSPRNG bootstrap password if no password was configured via file or env.
    pub fn bootstrap_password(&self) -> Option<&str> {
        self.generated_bootstrap_password.as_deref()
    }

    /// Authenticates an incoming control-plane request via Bearer token, Basic auth, or session cookie.
    pub fn authenticate_headers(&self, headers: &HeaderMap) -> Option<String> {
        if !self.enabled {
            return Some("anonymous".to_string());
        }

        if let Some(auth_val) = headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
        {
            if let Some(bearer) = strip_prefix_ignore_ascii_case(auth_val, "bearer ") {
                let token = bearer.trim();
                if let Some(static_tok) = &self.api_token {
                    if ct_str_eq(token, static_tok) {
                        return Some("api-token".to_string());
                    }
                }
                if let Some(user) = self.validate_session_token(token) {
                    return Some(user);
                }
            } else if let Some(b64) = strip_prefix_ignore_ascii_case(auth_val, "basic ") {
                if let Ok(decoded_bytes) = BASE64_STANDARD.decode(b64.trim()) {
                    if let Ok(decoded_str) = String::from_utf8(decoded_bytes) {
                        if let Some((user, pass)) = decoded_str.split_once(':') {
                            if self.verify_password_credentials(user, pass) {
                                return Some(self.username.clone());
                            }
                        }
                    }
                }
            }
        }

        if let Some(token) = extract_session_cookie(headers) {
            if let Some(user) = self.validate_session_token(&token) {
                return Some(user);
            }
        }

        None
    }

    /// Verifies username/password with per-IP brute-force protection and issues a CSPRNG session token.
    pub fn login(
        &self,
        client_ip: IpAddr,
        username: &str,
        password: &str,
    ) -> Result<String, LoginError> {
        if !self.enabled {
            return Ok(generate_session_token());
        }

        let rate = self.login_limiter.check(client_ip);
        if !rate.allowed {
            return Err(LoginError::RateLimited {
                retry_after_secs: rate.retry_after_secs,
            });
        }

        if !self.verify_password_credentials(username, password) {
            return Err(LoginError::InvalidCredentials);
        }

        self.prune_expired_sessions();
        let token = generate_session_token();
        self.sessions.insert(
            token.clone(),
            SessionRecord {
                username: self.username.clone(),
                expires_at: Instant::now() + self.session_ttl,
            },
        );
        Ok(token)
    }

    /// Revokes the active session token present in the request's Cookie or Bearer header.
    pub fn logout(&self, headers: &HeaderMap) {
        if let Some(token) = extract_session_cookie(headers) {
            self.sessions.remove(&token);
        }
        if let Some(auth_val) = headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
        {
            if let Some(bearer) = strip_prefix_ignore_ascii_case(auth_val, "bearer ") {
                self.sessions.remove(bearer.trim());
            }
        }
    }

    pub fn build_session_cookie(&self, token: &str) -> String {
        let secure = if self.secure_cookie { "; Secure" } else { "" };
        format!(
            "{SESSION_COOKIE_NAME}={token}; HttpOnly; SameSite=Strict; Path=/__neurawaf; Max-Age={}{secure}",
            self.session_ttl.as_secs()
        )
    }

    pub fn build_clear_cookie(&self) -> String {
        let secure = if self.secure_cookie { "; Secure" } else { "" };
        format!(
            "{SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/__neurawaf; Max-Age=0{secure}"
        )
    }

    fn verify_password_credentials(&self, username: &str, password: &str) -> bool {
        let user_ok = ct_str_eq(username, &self.username);
        let pass_ok = ct_str_eq(password, &self.password);
        user_ok & pass_ok
    }

    fn validate_session_token(&self, token: &str) -> Option<String> {
        let now = Instant::now();
        if let Some(entry) = self.sessions.get(token) {
            if entry.expires_at > now {
                return Some(entry.username.clone());
            }
        }
        self.sessions.remove(token);
        None
    }

    fn prune_expired_sessions(&self) {
        let now = Instant::now();
        self.sessions.retain(|_, record| record.expires_at > now);
    }
}

fn generate_session_token() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

fn generate_bootstrap_password() -> String {
    let raw = format!("{}", Uuid::new_v4().simple());
    format!("nwaf_{}", &raw[..20])
}

fn ct_str_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    ab.len() == bb.len() && bool::from(ab.ct_eq(bb))
}

fn strip_prefix_ignore_ascii_case<'a>(input: &'a str, prefix: &str) -> Option<&'a str> {
    if input.len() >= prefix.len() && input[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&input[prefix.len()..])
    } else {
        None
    }
}

fn extract_session_cookie(headers: &HeaderMap) -> Option<String> {
    for val in headers.get_all(axum::http::header::COOKIE) {
        if let Ok(raw) = val.to_str() {
            for part in raw.split(';') {
                let trimmed = part.trim();
                if let Some((name, value)) = trimmed.split_once('=') {
                    if name.trim() == SESSION_COOKIE_NAME && !value.trim().is_empty() {
                        return Some(value.trim().to_string());
                    }
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use axum::http::HeaderValue;

    use super::*;

    fn test_auth() -> AuthManager {
        AuthManager::from_config(&AuthConfig {
            enabled: true,
            username: "admin".to_string(),
            password: Some("s3cr3t-pass".to_string()),
            api_token: Some("tok_automation_123".to_string()),
            ..AuthConfig::default()
        })
    }

    #[test]
    fn supports_session_cookie_bearer_and_basic_auth() {
        let auth = test_auth();
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));

        assert_eq!(
            auth.login(ip, "admin", "wrong"),
            Err(LoginError::InvalidCredentials)
        );
        let token = auth.login(ip, "admin", "s3cr3t-pass").unwrap();

        // Session cookie
        let mut cookie_headers = HeaderMap::new();
        cookie_headers.insert(
            axum::http::header::COOKIE,
            HeaderValue::from_str(&format!("{SESSION_COOKIE_NAME}={token}")).unwrap(),
        );
        assert_eq!(
            auth.authenticate_headers(&cookie_headers).as_deref(),
            Some("admin")
        );

        // Logout invalidates session
        auth.logout(&cookie_headers);
        assert!(auth.authenticate_headers(&cookie_headers).is_none());

        // Static Bearer API token
        let mut bearer_headers = HeaderMap::new();
        bearer_headers.insert(
            axum::http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer tok_automation_123"),
        );
        assert_eq!(
            auth.authenticate_headers(&bearer_headers).as_deref(),
            Some("api-token")
        );

        // HTTP Basic auth
        let encoded = BASE64_STANDARD.encode("admin:s3cr3t-pass");
        let mut basic_headers = HeaderMap::new();
        basic_headers.insert(
            axum::http::header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Basic {encoded}")).unwrap(),
        );
        assert_eq!(
            auth.authenticate_headers(&basic_headers).as_deref(),
            Some("admin")
        );
    }

    #[test]
    fn rate_limits_repeated_login_attempts() {
        let auth = test_auth();
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99));
        for _ in 0..LOGIN_RATE_LIMIT_PER_MIN {
            assert_eq!(
                auth.login(ip, "admin", "wrong"),
                Err(LoginError::InvalidCredentials)
            );
        }
        assert!(matches!(
            auth.login(ip, "admin", "s3cr3t-pass"),
            Err(LoginError::RateLimited { .. })
        ));
    }
}
