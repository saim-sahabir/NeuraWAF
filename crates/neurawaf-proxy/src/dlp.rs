use std::sync::{OnceLock, RwLock};

use neurawaf_core::config::{DlpAction, DlpConfig};
use regex::{Captures, Regex};

#[derive(Debug, Clone)]
pub struct DlpOutcome {
    pub action: DlpAction,
    pub findings: Vec<&'static str>,
    pub match_count: usize,
    pub redacted_body: Option<Vec<u8>>,
}

struct CompiledDlpPatterns {
    private_key: Regex,
    secret_key: Regex,
    credit_card: Regex,
    ssn: Regex,
    stack_trace: Regex,
}

fn dlp_patterns() -> &'static CompiledDlpPatterns {
    static PATTERNS: OnceLock<CompiledDlpPatterns> = OnceLock::new();
    PATTERNS.get_or_init(|| CompiledDlpPatterns {
        private_key: Regex::new(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----[\s\S]{16,8192}?-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----",
        )
        .expect("valid private key regex"),
        secret_key: Regex::new(
            r"\b(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,}|sk-(?:proj-|live-)?[A-Za-z0-9_-]{20,}|sk_live_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b",
        )
        .expect("valid secret key regex"),
        credit_card: Regex::new(r"\b(?:\d[ -]?){13,19}\b").expect("valid credit card regex"),
        ssn: Regex::new(r"\b(\d{3})-(\d{2})-(\d{4})\b").expect("valid ssn regex"),
        stack_trace: Regex::new(
            r"(?:Traceback \(most recent call last\):[\s\S]{0,600}|thread '[^']+' panicked at [^\n]{1,300}|SQLSTATE\[[0-9A-Z]{5}\][^\n]{0,200}|(?:java\.lang\.[A-Za-z]+Exception|System\.[A-Za-z]+Exception):[^\n]{0,200})",
        )
        .expect("valid stack trace regex"),
    })
}

/// Runtime-configurable Outbound Response DLP (Data Leak Prevention) inspector.
pub struct DlpInspector {
    config: RwLock<DlpConfig>,
}

impl DlpInspector {
    pub fn new(config: DlpConfig) -> Self {
        Self {
            config: RwLock::new(config),
        }
    }

    pub fn config(&self) -> DlpConfig {
        self.config.read().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn update_config(&self, next: DlpConfig) -> Result<DlpConfig, String> {
        next.validate().map_err(|e| e.to_string())?;
        if let Ok(mut guard) = self.config.write() {
            *guard = next.clone();
        }
        Ok(next)
    }

    /// Inspects an outbound upstream HTTP response body for sensitive data leaks.
    /// Returns `None` if DLP is disabled, content-type is binary, payload exceeds `max_inspect_bytes`,
    /// or no sensitive data was detected.
    pub fn inspect(&self, content_type: Option<&str>, body: &[u8]) -> Option<DlpOutcome> {
        let cfg = self.config();
        if !cfg.enabled || body.is_empty() || body.len() > cfg.max_inspect_bytes {
            return None;
        }
        if !is_inspectable_content_type(content_type) {
            return None;
        }
        let text = std::str::from_utf8(body).ok()?;
        let patterns = dlp_patterns();

        let mut working = text.to_string();
        let mut findings: Vec<&'static str> = Vec::new();
        let mut match_count: usize = 0;

        if cfg.detect_private_keys {
            let mut hits = 0usize;
            let replaced = patterns
                .private_key
                .replace_all(&working, |_caps: &Captures<'_>| {
                    hits += 1;
                    "[REDACTED:PRIVATE_KEY]"
                });
            if hits > 0 {
                working = replaced.into_owned();
                match_count += hits;
                findings.push("private_key");
            }
        }

        if cfg.detect_secrets {
            let mut hits = 0usize;
            let replaced = patterns
                .secret_key
                .replace_all(&working, |_caps: &Captures<'_>| {
                    hits += 1;
                    "[REDACTED:SECRET_KEY]"
                });
            if hits > 0 {
                working = replaced.into_owned();
                match_count += hits;
                findings.push("secret_key");
            }
        }

        if cfg.detect_credit_cards {
            let mut hits = 0usize;
            let replaced = patterns
                .credit_card
                .replace_all(&working, |caps: &Captures<'_>| {
                    let raw = caps.get(0).map(|m| m.as_str()).unwrap_or("");
                    if is_valid_credit_card(raw) {
                        hits += 1;
                        "[REDACTED:CREDIT_CARD]".to_string()
                    } else {
                        raw.to_string()
                    }
                });
            if hits > 0 {
                working = replaced.into_owned();
                match_count += hits;
                findings.push("credit_card");
            }
        }

        if cfg.detect_ssn {
            let mut hits = 0usize;
            let replaced = patterns.ssn.replace_all(&working, |caps: &Captures<'_>| {
                let full = caps.get(0).map(|m| m.as_str()).unwrap_or("");
                let area: u16 = caps
                    .get(1)
                    .and_then(|m| m.as_str().parse().ok())
                    .unwrap_or(0);
                let group: u16 = caps
                    .get(2)
                    .and_then(|m| m.as_str().parse().ok())
                    .unwrap_or(0);
                let serial: u16 = caps
                    .get(3)
                    .and_then(|m| m.as_str().parse().ok())
                    .unwrap_or(0);
                if area != 0 && area != 666 && area < 900 && group != 0 && serial != 0 {
                    hits += 1;
                    "[REDACTED:SSN]".to_string()
                } else {
                    full.to_string()
                }
            });
            if hits > 0 {
                working = replaced.into_owned();
                match_count += hits;
                findings.push("ssn");
            }
        }

        if cfg.detect_stack_traces {
            let mut hits = 0usize;
            let replaced = patterns
                .stack_trace
                .replace_all(&working, |_caps: &Captures<'_>| {
                    hits += 1;
                    "[REDACTED:STACK_TRACE]"
                });
            if hits > 0 {
                working = replaced.into_owned();
                match_count += hits;
                findings.push("stack_trace");
            }
        }

        if match_count == 0 {
            return None;
        }

        let redacted_body = if cfg.action == DlpAction::Redact {
            Some(working.into_bytes())
        } else {
            None
        };

        Some(DlpOutcome {
            action: cfg.action,
            findings,
            match_count,
            redacted_body,
        })
    }
}

fn is_inspectable_content_type(content_type: Option<&str>) -> bool {
    let Some(raw) = content_type else {
        return true;
    };
    let ct = raw.trim().to_ascii_lowercase();
    if ct.is_empty() {
        return true;
    }
    ct.starts_with("text/")
        || ct.contains("json")
        || ct.contains("xml")
        || ct.contains("javascript")
        || ct.contains("ecmascript")
        || ct.contains("x-www-form-urlencoded")
        || ct.contains("graphql")
}

/// Validates a candidate payment card sequence (13–19 digits) using the Luhn checksum algorithm.
fn is_valid_credit_card(raw: &str) -> bool {
    let digits: Vec<u32> = raw
        .bytes()
        .filter(|b| b.is_ascii_digit())
        .map(|b| (b - b'0') as u32)
        .collect();
    if !(13..=19).contains(&digits.len()) {
        return false;
    }
    // Reject trivial all-zero or repeated-digit sequences
    if digits.iter().all(|&d| d == digits[0]) {
        return false;
    }
    let mut sum = 0u32;
    let mut double = false;
    for &d in digits.iter().rev() {
        let mut v = d;
        if double {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
        double = !double;
    }
    sum % 10 == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_luhn_cards_secrets_pem_ssn_and_stack_traces() {
        let inspector = DlpInspector::new(DlpConfig {
            enabled: true,
            action: DlpAction::Redact,
            ..DlpConfig::default()
        });

        // Build synthetic fixtures dynamically to keep test vectors clean
        let pan = ["4111", "1111", "1111", "1111"].join("-");
        let aws = format!("{}IOSFODNN7EXAMPLE", "AKIA");
        let pem = format!(
            "{}BEGIN PRIVATE KEY{}\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\n{}END PRIVATE KEY{}",
            "-----", "-----", "-----", "-----"
        );
        let payload = format!(
            "{{\"card\":\"{pan}\",\"order\":\"1234567890123456\",\"aws\":\"{aws}\",\"ssn\":\"123-45-6789\",\"pem\":\"{pem}\",\"err\":\"SQLSTATE[42S02]: Base table not found\"}}"
        );

        let out = inspector
            .inspect(Some("application/json; charset=utf-8"), payload.as_bytes())
            .expect("expected DLP findings");

        assert_eq!(out.action, DlpAction::Redact);
        assert!(out.findings.contains(&"credit_card"));
        assert!(out.findings.contains(&"secret_key"));
        assert!(out.findings.contains(&"private_key"));
        assert!(out.findings.contains(&"ssn"));
        assert!(out.findings.contains(&"stack_trace"));

        let redacted = String::from_utf8(out.redacted_body.unwrap()).unwrap();
        assert!(redacted.contains("[REDACTED:CREDIT_CARD]"));
        assert!(redacted.contains("[REDACTED:SECRET_KEY]"));
        assert!(redacted.contains("[REDACTED:PRIVATE_KEY]"));
        assert!(redacted.contains("[REDACTED:SSN]"));
        assert!(redacted.contains("[REDACTED:STACK_TRACE]"));
        // Non-Luhn 16-digit order number must remain untouched
        assert!(redacted.contains("\"order\":\"1234567890123456\""));
        assert!(!redacted.contains(&pan));
        assert!(!redacted.contains(&aws));
    }

    #[test]
    fn skips_binary_content_types_and_supports_block_mode() {
        let inspector = DlpInspector::new(DlpConfig {
            enabled: true,
            action: DlpAction::Block,
            ..DlpConfig::default()
        });
        let leak = format!("token={}IOSFODNN7EXAMPLE", "AKIA");

        assert!(inspector
            .inspect(Some("image/png"), leak.as_bytes())
            .is_none());

        let blocked = inspector
            .inspect(Some("text/plain"), leak.as_bytes())
            .expect("expected block outcome");
        assert_eq!(blocked.action, DlpAction::Block);
        assert!(blocked.redacted_body.is_none());
        assert_eq!(blocked.findings, vec!["secret_key"]);
    }
}
