use neurawaf_core::models::{InspectionRequest, ThreatCategory, ThreatFinding};
use regex::Regex;

struct Rule {
    id: &'static str,
    category: ThreatCategory,
    severity: f32,
    description: &'static str,
    pattern: Regex,
    target: RuleTarget,
}

#[derive(Clone, Copy)]
enum RuleTarget {
    Payload,
    UserAgent,
}

pub struct RuleEngine {
    rules: Vec<Rule>,
}

impl Default for RuleEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl RuleEngine {
    pub fn new() -> Self {
        let specs: Vec<(
            &'static str,
            ThreatCategory,
            f32,
            &'static str,
            &'static str,
            RuleTarget,
        )> = vec![
            (
                "SQLI-001",
                ThreatCategory::SqlInjection,
                0.92,
                "SQL injection UNION/SELECT/DDL keyword sequence detected",
                r"(?i)(?:\bunion\b\s+(?:all\s+)?\bselect\b|\bselect\b.+\bfrom\b\s+\b(?:information_schema|pg_catalog|mysql|sqlite_master)\b|\b(?:drop|truncate|alter)\b\s+\b(?:table|database)\b)",
                RuleTarget::Payload,
            ),
            (
                "SQLI-002",
                ThreatCategory::SqlInjection,
                0.88,
                "SQL injection boolean tautology or time-based probe detected",
                r"(?i)(?:(?:'|%27)\s*(?:or|and)\s*(?:'?\d+'?\s*=\s*'?\d+'?|true)\b|\b(?:sleep|pg_sleep|benchmark|waitfor\s+delay)\s*\(|(?:'|--|;)\s*(?:or|and)\s+\d+\s*=\s*\d+)",
                RuleTarget::Payload,
            ),
            (
                "XSS-001",
                ThreatCategory::Xss,
                0.90,
                "Cross-site scripting <script> tag or inline JS event handler detected",
                r"(?i)(?:<\s*script\b[^>]*>|javascript\s*:|\bon(?:error|load|click|mouseover|focus|submit)\s*=)",
                RuleTarget::Payload,
            ),
            (
                "XSS-002",
                ThreatCategory::Xss,
                0.80,
                "Cross-site scripting DOM sink or embedded active element detected",
                r"(?i)(?:<\s*(?:iframe|svg|object|embed)\b[^>]*\b(?:src|onload|onerror|data)\s*=|document\.(?:cookie|domain|write)|window\.location\s*=)",
                RuleTarget::Payload,
            ),
            (
                "PT-001",
                ThreatCategory::PathTraversal,
                0.92,
                "Directory path traversal or sensitive system file probe detected",
                r"(?i)(?:\.\.(?:/|\\|%2f|%5c)|/etc/(?:passwd|shadow|hosts)|\\windows\\system32|boot\.ini)",
                RuleTarget::Payload,
            ),
            (
                "CMDI-001",
                ThreatCategory::CommandInjection,
                0.90,
                "OS command injection shell metacharacter sequence detected",
                r"(?i)(?:(?:;|\||&&)\s*(?:cat|ls|id|whoami|uname|wget|curl|nc|bash|sh|python3?|perl|powershell)\b|\$\([^)]+\)|`[^`]+`)",
                RuleTarget::Payload,
            ),
            (
                "SSRF-001",
                ThreatCategory::Ssrf,
                0.88,
                "Server-side request forgery metadata or dangerous URI scheme detected",
                r"(?i)(?:169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|\b(?:file|gopher|dict)://)",
                RuleTarget::Payload,
            ),
            (
                "SCAN-001",
                ThreatCategory::ScannerProbe,
                0.70,
                "Known automated vulnerability scanner User-Agent detected",
                r"(?i)\b(?:sqlmap|nikto|acunetix|nessus|masscan|wpscan|dirbuster|gobuster|nuclei)\b",
                RuleTarget::UserAgent,
            ),
        ];

        let rules = specs
            .into_iter()
            .map(|(id, category, severity, description, expr, target)| Rule {
                id,
                category,
                severity,
                description,
                pattern: Regex::new(expr).expect("built-in WAF regex must compile"),
                target,
            })
            .collect();

        Self { rules }
    }

    /// Evaluates all built-in signature rules against normalized request fields.
    pub fn evaluate(&self, req: &InspectionRequest) -> (f32, Vec<ThreatFinding>) {
        let mut findings = Vec::new();

        let normalized_path = decode_multi_pass(&req.path, 2);
        let normalized_query = req
            .query
            .as_deref()
            .map(|q| decode_multi_pass(&q.replace('+', " "), 2))
            .unwrap_or_default();
        let normalized_body = decode_multi_pass(&req.body, 2);
        let user_agent = req
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
            .map(|(_, v)| v.as_str())
            .unwrap_or("");

        let surfaces: [(&str, &str); 3] = [
            ("path", &normalized_path),
            ("query", &normalized_query),
            ("body", &normalized_body),
        ];

        for rule in &self.rules {
            match rule.target {
                RuleTarget::Payload => {
                    for (location, content) in surfaces {
                        if !content.is_empty() && rule.pattern.is_match(content) {
                            findings.push(ThreatFinding {
                                rule_id: rule.id.to_string(),
                                category: rule.category,
                                severity: rule.severity,
                                description: rule.description.to_string(),
                                location: location.to_string(),
                            });
                            break;
                        }
                    }
                }
                RuleTarget::UserAgent => {
                    if !user_agent.is_empty() && rule.pattern.is_match(user_agent) {
                        findings.push(ThreatFinding {
                            rule_id: rule.id.to_string(),
                            category: rule.category,
                            severity: rule.severity,
                            description: rule.description.to_string(),
                            location: "header:user-agent".to_string(),
                        });
                    }
                }
            }
        }

        // Noisy-OR combination: multiple findings compound smoothly into [0.0, 1.0].
        let benign_prob = findings
            .iter()
            .fold(1.0_f32, |acc, f| acc * (1.0 - f.severity.clamp(0.0, 1.0)));
        let rule_score = (1.0 - benign_prob).clamp(0.0, 1.0);

        (rule_score, findings)
    }
}

/// Decodes percent-encoded byte sequences up to `max_passes` times to counter double-encoding evasion.
pub fn decode_multi_pass(input: &str, max_passes: usize) -> String {
    let mut current = input.to_string();
    for _ in 0..max_passes {
        let decoded = percent_decode_once(&current);
        if decoded == current {
            break;
        }
        current = decoded;
    }
    current
}

fn percent_decode_once(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }

    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr};

    use super::*;

    fn req(path: &str, query: Option<&str>, body: &str) -> InspectionRequest {
        InspectionRequest::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            "GET",
            path,
            query.map(ToString::to_string),
            HashMap::new(),
            body,
        )
    }

    #[test]
    fn allows_benign_request() {
        let engine = RuleEngine::new();
        let (score, findings) = engine.evaluate(&req("/api/v1/users", Some("page=2&sort=asc"), ""));
        assert_eq!(score, 0.0);
        assert!(findings.is_empty());
    }

    #[test]
    fn detects_url_encoded_sqli() {
        let engine = RuleEngine::new();
        let (score, findings) = engine.evaluate(&req(
            "/login",
            Some("user=admin%27%20OR%20%271%27=%271"),
            "",
        ));
        assert!(score >= 0.85);
        assert!(findings
            .iter()
            .any(|f| f.category == ThreatCategory::SqlInjection));
    }

    #[test]
    fn detects_double_encoded_traversal() {
        let engine = RuleEngine::new();
        let (score, findings) = engine.evaluate(&req("/files/%252e%252e%252fetc/passwd", None, ""));
        assert!(score >= 0.90);
        assert!(findings
            .iter()
            .any(|f| f.category == ThreatCategory::PathTraversal));
    }
}
