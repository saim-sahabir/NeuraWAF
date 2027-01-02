use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};

use dashmap::DashMap;
use serde::Serialize;

use crate::config::DlpAction;
use crate::models::{Decision, ThreatCategory, Verdict};

#[derive(Default)]
pub struct MetricsRegistry {
    total_requests: AtomicU64,
    allowed_requests: AtomicU64,
    blocked_requests: AtomicU64,
    monitored_flags: AtomicU64,
    challenged_requests: AtomicU64,
    rate_limited_requests: AtomicU64,
    upstream_errors: AtomicU64,
    alerts_sent: AtomicU64,
    alerts_failed: AtomicU64,
    dlp_redactions: AtomicU64,
    dlp_blocks: AtomicU64,
    dlp_monitored: AtomicU64,
    total_inspection_latency_us: AtomicU64,
    categories: DashMap<ThreatCategory, u64>,
}

#[derive(Debug, Serialize)]
pub struct MetricsSnapshot {
    pub total_requests: u64,
    pub allowed_requests: u64,
    pub blocked_requests: u64,
    pub monitored_flags: u64,
    pub challenged_requests: u64,
    pub rate_limited_requests: u64,
    pub upstream_errors: u64,
    pub alerts_sent: u64,
    pub alerts_failed: u64,
    pub dlp_redactions: u64,
    pub dlp_blocks: u64,
    pub dlp_monitored: u64,
    pub avg_inspection_latency_us: f64,
    pub threats_by_category: HashMap<ThreatCategory, u64>,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct PrometheusExtras {
    pub custom_rules_total: usize,
    pub custom_rules_enabled: usize,
    pub ip_blocklist_size: usize,
    pub ip_allowlist_size: usize,
    pub sites_total: usize,
    pub sites_enabled: usize,
    pub upstreams_total: usize,
    pub upstreams_healthy: usize,
    pub path_rate_limits_total: usize,
    pub path_rate_limits_enabled: usize,
}

impl MetricsRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_rate_limited(&self) {
        self.total_requests.fetch_add(1, Ordering::Relaxed);
        self.rate_limited_requests.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_ip_blocked(&self) {
        self.total_requests.fetch_add(1, Ordering::Relaxed);
        self.blocked_requests.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_ip_allowed(&self) {
        self.total_requests.fetch_add(1, Ordering::Relaxed);
        self.allowed_requests.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_alert_sent(&self) {
        self.alerts_sent.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_alert_failed(&self) {
        self.alerts_failed.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_dlp(&self, action: DlpAction) {
        match action {
            DlpAction::Redact => {
                self.dlp_redactions.fetch_add(1, Ordering::Relaxed);
            }
            DlpAction::Block => {
                self.dlp_blocks.fetch_add(1, Ordering::Relaxed);
            }
            DlpAction::Monitor => {
                self.dlp_monitored.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub fn record_verdict(&self, verdict: &Verdict) {
        self.total_requests.fetch_add(1, Ordering::Relaxed);
        self.total_inspection_latency_us
            .fetch_add(verdict.latency_us, Ordering::Relaxed);

        match verdict.decision {
            Decision::Allow => {
                self.allowed_requests.fetch_add(1, Ordering::Relaxed);
            }
            Decision::Block => {
                self.blocked_requests.fetch_add(1, Ordering::Relaxed);
            }
            Decision::MonitorFlag => {
                self.monitored_flags.fetch_add(1, Ordering::Relaxed);
            }
            Decision::Challenged => {
                self.challenged_requests.fetch_add(1, Ordering::Relaxed);
            }
            Decision::RateLimited => {
                self.rate_limited_requests.fetch_add(1, Ordering::Relaxed);
            }
        }

        for finding in &verdict.findings {
            *self.categories.entry(finding.category).or_insert(0) += 1;
        }
        if let Some(ai_cat) = verdict.ai_assessment.category {
            *self.categories.entry(ai_cat).or_insert(0) += 1;
        }
    }

    pub fn record_upstream_error(&self) {
        self.upstream_errors.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> MetricsSnapshot {
        let total = self.total_requests.load(Ordering::Relaxed);
        let rate_limited = self.rate_limited_requests.load(Ordering::Relaxed);
        let inspected = total.saturating_sub(rate_limited);
        let total_latency = self.total_inspection_latency_us.load(Ordering::Relaxed);
        let avg_latency = if inspected > 0 {
            total_latency as f64 / inspected as f64
        } else {
            0.0
        };

        let threats_by_category = self
            .categories
            .iter()
            .map(|entry| (*entry.key(), *entry.value()))
            .collect();

        MetricsSnapshot {
            total_requests: total,
            allowed_requests: self.allowed_requests.load(Ordering::Relaxed),
            blocked_requests: self.blocked_requests.load(Ordering::Relaxed),
            monitored_flags: self.monitored_flags.load(Ordering::Relaxed),
            challenged_requests: self.challenged_requests.load(Ordering::Relaxed),
            rate_limited_requests: rate_limited,
            upstream_errors: self.upstream_errors.load(Ordering::Relaxed),
            alerts_sent: self.alerts_sent.load(Ordering::Relaxed),
            alerts_failed: self.alerts_failed.load(Ordering::Relaxed),
            dlp_redactions: self.dlp_redactions.load(Ordering::Relaxed),
            dlp_blocks: self.dlp_blocks.load(Ordering::Relaxed),
            dlp_monitored: self.dlp_monitored.load(Ordering::Relaxed),
            avg_inspection_latency_us: avg_latency,
            threats_by_category,
        }
    }

    /// Renders metrics in Prometheus text exposition format (version 0.0.4).
    pub fn render_prometheus(&self, extras: PrometheusExtras) -> String {
        let snap = self.snapshot();
        let mut out = String::with_capacity(1024);

        let _ = writeln!(
            out,
            "# HELP neurawaf_requests_total Total HTTP requests handled by NeuraWAF."
        );
        let _ = writeln!(out, "# TYPE neurawaf_requests_total counter");
        let _ = writeln!(out, "neurawaf_requests_total {}", snap.total_requests);

        let _ = writeln!(
            out,
            "# HELP neurawaf_requests_by_decision_total HTTP requests partitioned by WAF decision."
        );
        let _ = writeln!(out, "# TYPE neurawaf_requests_by_decision_total counter");
        let _ = writeln!(
            out,
            "neurawaf_requests_by_decision_total{{decision=\"allow\"}} {}",
            snap.allowed_requests
        );
        let _ = writeln!(
            out,
            "neurawaf_requests_by_decision_total{{decision=\"block\"}} {}",
            snap.blocked_requests
        );
        let _ = writeln!(
            out,
            "neurawaf_requests_by_decision_total{{decision=\"monitor_flag\"}} {}",
            snap.monitored_flags
        );
        let _ = writeln!(
            out,
            "neurawaf_requests_by_decision_total{{decision=\"challenged\"}} {}",
            snap.challenged_requests
        );
        let _ = writeln!(
            out,
            "neurawaf_requests_by_decision_total{{decision=\"rate_limited\"}} {}",
            snap.rate_limited_requests
        );

        let _ = writeln!(
            out,
            "# HELP neurawaf_upstream_errors_total Upstream forwarding errors."
        );
        let _ = writeln!(out, "# TYPE neurawaf_upstream_errors_total counter");
        let _ = writeln!(
            out,
            "neurawaf_upstream_errors_total {}",
            snap.upstream_errors
        );

        let _ = writeln!(
            out,
            "# HELP neurawaf_inspection_latency_avg_microseconds Average WAF inspection latency in microseconds."
        );
        let _ = writeln!(
            out,
            "# TYPE neurawaf_inspection_latency_avg_microseconds gauge"
        );
        let _ = writeln!(
            out,
            "neurawaf_inspection_latency_avg_microseconds {:.2}",
            snap.avg_inspection_latency_us
        );

        let _ = writeln!(
            out,
            "# HELP neurawaf_threats_detected_total Threats matched by category."
        );
        let _ = writeln!(out, "# TYPE neurawaf_threats_detected_total counter");
        let mut sorted_cats: Vec<(&ThreatCategory, &u64)> =
            snap.threats_by_category.iter().collect();
        sorted_cats.sort_by_key(|(cat, _)| category_label(**cat));
        for (cat, count) in sorted_cats {
            let _ = writeln!(
                out,
                "neurawaf_threats_detected_total{{category=\"{}\"}} {}",
                category_label(*cat),
                count
            );
        }

        let _ = writeln!(
            out,
            "# HELP neurawaf_alerts_total Webhook alert deliveries by outcome."
        );
        let _ = writeln!(out, "# TYPE neurawaf_alerts_total counter");
        let _ = writeln!(
            out,
            "neurawaf_alerts_total{{status=\"sent\"}} {}",
            snap.alerts_sent
        );
        let _ = writeln!(
            out,
            "neurawaf_alerts_total{{status=\"failed\"}} {}",
            snap.alerts_failed
        );

        let _ = writeln!(
            out,
            "# HELP neurawaf_custom_rules_total Total configured custom WAF rules."
        );
        let _ = writeln!(out, "# TYPE neurawaf_custom_rules_total gauge");
        let _ = writeln!(
            out,
            "neurawaf_custom_rules_total {}",
            extras.custom_rules_total
        );

        let _ = writeln!(
            out,
            "# HELP neurawaf_custom_rules_enabled Currently active custom WAF rules."
        );
        let _ = writeln!(out, "# TYPE neurawaf_custom_rules_enabled gauge");
        let _ = writeln!(
            out,
            "neurawaf_custom_rules_enabled {}",
            extras.custom_rules_enabled
        );

        let _ = writeln!(
            out,
            "# HELP neurawaf_ip_list_entries Current entries in IP access control lists."
        );
        let _ = writeln!(out, "# TYPE neurawaf_ip_list_entries gauge");
        let _ = writeln!(
            out,
            "neurawaf_ip_list_entries{{list=\"blocklist\"}} {}",
            extras.ip_blocklist_size
        );
        let _ = writeln!(
            out,
            "neurawaf_ip_list_entries{{list=\"allowlist\"}} {}",
            extras.ip_allowlist_size
        );

        let _ = writeln!(
            out,
            "# HELP neurawaf_sites_total Total configured virtual-host site routes."
        );
        let _ = writeln!(out, "# TYPE neurawaf_sites_total gauge");
        let _ = writeln!(out, "neurawaf_sites_total {}", extras.sites_total);

        let _ = writeln!(
            out,
            "# HELP neurawaf_sites_enabled Currently active virtual-host site routes."
        );
        let _ = writeln!(out, "# TYPE neurawaf_sites_enabled gauge");
        let _ = writeln!(out, "neurawaf_sites_enabled {}", extras.sites_enabled);

        let _ = writeln!(
            out,
            "# HELP neurawaf_upstreams_total Total configured upstream backend nodes."
        );
        let _ = writeln!(out, "# TYPE neurawaf_upstreams_total gauge");
        let _ = writeln!(out, "neurawaf_upstreams_total {}", extras.upstreams_total);

        let _ = writeln!(
            out,
            "# HELP neurawaf_upstreams_healthy Currently healthy upstream backend nodes."
        );
        let _ = writeln!(out, "# TYPE neurawaf_upstreams_healthy gauge");
        let _ = writeln!(
            out,
            "neurawaf_upstreams_healthy {}",
            extras.upstreams_healthy
        );

        let _ = writeln!(
            out,
            "# HELP neurawaf_dlp_events_total Outbound response DLP detections partitioned by action."
        );
        let _ = writeln!(out, "# TYPE neurawaf_dlp_events_total counter");
        let _ = writeln!(
            out,
            "neurawaf_dlp_events_total{{action=\"redact\"}} {}",
            snap.dlp_redactions
        );
        let _ = writeln!(
            out,
            "neurawaf_dlp_events_total{{action=\"block\"}} {}",
            snap.dlp_blocks
        );
        let _ = writeln!(
            out,
            "neurawaf_dlp_events_total{{action=\"monitor\"}} {}",
            snap.dlp_monitored
        );

        let _ = writeln!(
            out,
            "# HELP neurawaf_path_rate_limits_total Total configured per-path rate-limit rules."
        );
        let _ = writeln!(out, "# TYPE neurawaf_path_rate_limits_total gauge");
        let _ = writeln!(
            out,
            "neurawaf_path_rate_limits_total {}",
            extras.path_rate_limits_total
        );

        let _ = writeln!(
            out,
            "# HELP neurawaf_path_rate_limits_enabled Currently active per-path rate-limit rules."
        );
        let _ = writeln!(out, "# TYPE neurawaf_path_rate_limits_enabled gauge");
        let _ = writeln!(
            out,
            "neurawaf_path_rate_limits_enabled {}",
            extras.path_rate_limits_enabled
        );

        out
    }
}

fn category_label(cat: ThreatCategory) -> &'static str {
    match cat {
        ThreatCategory::SqlInjection => "sql_injection",
        ThreatCategory::Xss => "xss",
        ThreatCategory::PathTraversal => "path_traversal",
        ThreatCategory::CommandInjection => "command_injection",
        ThreatCategory::Ssrf => "ssrf",
        ThreatCategory::ScannerProbe => "scanner_probe",
        ThreatCategory::StatisticalAnomaly => "statistical_anomaly",
        ThreatCategory::AiSemantic => "ai_semantic",
        ThreatCategory::PromptInjection => "prompt_injection",
        ThreatCategory::BehavioralBot => "behavioral_bot",
        ThreatCategory::CustomRule => "custom_rule",
    }
}
