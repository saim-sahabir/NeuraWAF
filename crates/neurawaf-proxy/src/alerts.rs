use std::env;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use chrono::Utc;
use dashmap::DashMap;
use neurawaf_core::config::{AlertFormat, AlertsConfig};
use neurawaf_core::events::SecurityEvent;
use neurawaf_core::metrics::MetricsRegistry;
use neurawaf_core::models::Decision;
use serde_json::{json, Value};
use tracing::{debug, warn};

/// Asynchronous webhook alert dispatcher with per-(IP, path) cooldown deduplication.
///
/// Supports Generic JSON, Slack Incoming Webhooks, and Discord Webhooks.
pub struct AlertDispatcher {
    config: RwLock<AlertsConfig>,
    cooldowns: DashMap<(IpAddr, String), Instant>,
    client: reqwest::Client,
}

impl AlertDispatcher {
    pub fn new(config: AlertsConfig) -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .expect("failed to build webhook alert HTTP client");

        Self {
            config: RwLock::new(config),
            cooldowns: DashMap::new(),
            client,
        }
    }

    pub fn config(&self) -> AlertsConfig {
        self.config.read().map(|c| c.clone()).unwrap_or_default()
    }

    pub fn update_config(&self, next: AlertsConfig) -> Result<AlertsConfig, String> {
        if !(0.0..=1.0).contains(&next.min_score) {
            return Err("min_score must be between 0.0 and 1.0".to_string());
        }
        if let Ok(mut guard) = self.config.write() {
            *guard = next.clone();
        }
        Ok(next)
    }

    /// Evaluates alert thresholds & cooldowns and dispatches a webhook asynchronously.
    pub fn notify_if_needed(&self, event: SecurityEvent, metrics: Arc<MetricsRegistry>) {
        let cfg = self.config();
        if !cfg.enabled {
            return;
        }

        let should_alert = match event.decision {
            Decision::Block | Decision::MonitorFlag => event.combined_score >= cfg.min_score,
            Decision::RateLimited => cfg.alert_on_rate_limit,
            Decision::Allow | Decision::Challenged => false,
        };
        if !should_alert {
            return;
        }

        let Some(url) = resolve_webhook_url(&cfg) else {
            return;
        };

        if cfg.cooldown_secs > 0 {
            let key = (event.client_ip, event.path.clone());
            let now = Instant::now();
            let cooldown = Duration::from_secs(cfg.cooldown_secs);
            if let Some(last) = self.cooldowns.get(&key) {
                if now.duration_since(*last) < cooldown {
                    debug!(client_ip = %event.client_ip, path = %event.path, "Suppressed duplicate webhook alert within cooldown");
                    return;
                }
            }
            self.cooldowns.insert(key, now);
        }

        let payload = format_payload(cfg.format, &event);
        let client = self.client.clone();

        tokio::spawn(async move {
            match client.post(&url).json(&payload).send().await {
                Ok(resp) if resp.status().is_success() => {
                    metrics.record_alert_sent();
                }
                Ok(resp) => {
                    metrics.record_alert_failed();
                    warn!(status = %resp.status(), "Webhook alert endpoint returned non-2xx status");
                }
                Err(err) => {
                    metrics.record_alert_failed();
                    warn!(error = %err, "Failed delivering webhook alert");
                }
            }
        });
    }

    /// Sends a synchronous test alert so operators can verify webhook connectivity from the UI/API.
    pub async fn send_test_alert(&self, metrics: &MetricsRegistry) -> Result<(), String> {
        let cfg = self.config();
        let url = resolve_webhook_url(&cfg).ok_or_else(|| {
            "No webhook URL configured (set webhook_url or NEURAWAF_WEBHOOK_URL)".to_string()
        })?;

        let sample = SecurityEvent::synthetic(
            format!("test-{}", uuid::Uuid::new_v4().simple()),
            IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 42)),
            "GET".to_string(),
            "/__neurawaf/test-alert".to_string(),
            Some("probe=1".to_string()),
            Decision::Block,
            "Test alert triggered from NeuraWAF Control Panel",
        );

        let payload = format_payload(cfg.format, &sample);
        match self.client.post(&url).json(&payload).send().await {
            Ok(resp) if resp.status().is_success() => {
                metrics.record_alert_sent();
                Ok(())
            }
            Ok(resp) => {
                metrics.record_alert_failed();
                Err(format!("Webhook returned HTTP {}", resp.status().as_u16()))
            }
            Err(err) => {
                metrics.record_alert_failed();
                Err(format!("Webhook request failed: {err}"))
            }
        }
    }
}

fn resolve_webhook_url(cfg: &AlertsConfig) -> Option<String> {
    if let Some(direct) = cfg.webhook_url.as_deref() {
        let trimmed = direct.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    env::var(&cfg.webhook_url_env)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub fn format_payload(format: AlertFormat, event: &SecurityEvent) -> Value {
    let decision_str = match event.decision {
        Decision::Block => "BLOCKED",
        Decision::MonitorFlag => "MONITOR_FLAG",
        Decision::Challenged => "CHALLENGED",
        Decision::RateLimited => "RATE_LIMITED",
        Decision::Allow => "ALLOW",
    };

    let rules_summary = if event.findings.is_empty() {
        "None".to_string()
    } else {
        event
            .findings
            .iter()
            .map(|f| f.rule_id.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    };

    let full_path = match &event.query {
        Some(q) if !q.is_empty() => format!("{}?{}", event.path, q),
        _ => event.path.clone(),
    };

    match format {
        AlertFormat::Generic => json!({
            "event": "neurawaf_threat_alert",
            "timestamp": event.timestamp.to_rfc3339(),
            "request_id": event.request_id,
            "decision": decision_str,
            "client_ip": event.client_ip.to_string(),
            "method": event.method,
            "path": full_path,
            "combined_score": event.combined_score,
            "rule_score": event.rule_score,
            "ai_score": event.ai_score,
            "findings": event.findings,
            "ai_reasoning": event.ai_reasoning,
        }),
        AlertFormat::Slack => json!({
            "text": format!(
                "[NeuraWAF] {} {} {} from {} (score {:.2})",
                decision_str, event.method, full_path, event.client_ip, event.combined_score
            ),
            "blocks": [
                {
                    "type": "header",
                    "text": {
                        "type": "plain_text",
                        "text": format!("NeuraWAF Security Alert — {decision_str}")
                    }
                },
                {
                    "type": "section",
                    "fields": [
                        { "type": "mrkdwn", "text": format!("*Client IP:*\n`{}`", event.client_ip) },
                        { "type": "mrkdwn", "text": format!("*Threat Score:*\n`{:.2}` (Rule `{:.2}` / AI `{:.2}`)", event.combined_score, event.rule_score, event.ai_score) },
                        { "type": "mrkdwn", "text": format!("*Request:*\n`{} {}`", event.method, full_path) },
                        { "type": "mrkdwn", "text": format!("*Matched Rules:*\n`{}`", rules_summary) }
                    ]
                },
                {
                    "type": "context",
                    "elements": [
                        { "type": "mrkdwn", "text": format!("AI Reasoning: {} · Request ID `{}`", event.ai_reasoning, event.request_id) }
                    ]
                }
            ]
        }),
        AlertFormat::Discord => {
            let color = match event.decision {
                Decision::Block => 0xDC2626_u32,
                Decision::MonitorFlag | Decision::Challenged | Decision::RateLimited => {
                    0xD97706_u32
                }
                Decision::Allow => 0x059669_u32,
            };
            json!({
                "username": "NeuraWAF",
                "embeds": [{
                    "title": format!("Security Alert — {decision_str}"),
                    "color": color,
                    "timestamp": Utc::now().to_rfc3339(),
                    "fields": [
                        { "name": "Client IP", "value": format!("`{}`", event.client_ip), "inline": true },
                        { "name": "Score", "value": format!("`{:.2}`", event.combined_score), "inline": true },
                        { "name": "Request", "value": format!("`{} {}`", event.method, full_path), "inline": false },
                        { "name": "Matched Rules", "value": format!("`{}`", rules_summary), "inline": true },
                        { "name": "AI Reasoning", "value": event.ai_reasoning, "inline": false }
                    ],
                    "footer": { "text": format!("Request ID: {}", event.request_id) }
                }]
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[test]
    fn formats_generic_slack_and_discord_payloads() {
        let ev = SecurityEvent::synthetic(
            "req-42".into(),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            "POST".into(),
            "/login".into(),
            None,
            Decision::Block,
            "SQLi detected",
        );

        let generic = format_payload(AlertFormat::Generic, &ev);
        assert_eq!(generic["event"], "neurawaf_threat_alert");
        assert_eq!(generic["decision"], "BLOCKED");

        let slack = format_payload(AlertFormat::Slack, &ev);
        assert!(slack["blocks"].is_array());
        assert!(slack["text"].as_str().unwrap().contains("BLOCKED"));

        let discord = format_payload(AlertFormat::Discord, &ev);
        assert_eq!(discord["username"], "NeuraWAF");
        assert_eq!(discord["embeds"][0]["color"], 0xDC2626);
    }
}
