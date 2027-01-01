use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};

use dashmap::DashMap;
use serde::Serialize;

use crate::models::{Decision, ThreatCategory, Verdict};

#[derive(Default)]
pub struct MetricsRegistry {
    total_requests: AtomicU64,
    allowed_requests: AtomicU64,
    blocked_requests: AtomicU64,
    monitored_flags: AtomicU64,
    rate_limited_requests: AtomicU64,
    upstream_errors: AtomicU64,
    total_inspection_latency_us: AtomicU64,
    categories: DashMap<ThreatCategory, u64>,
}

#[derive(Debug, Serialize)]
pub struct MetricsSnapshot {
    pub total_requests: u64,
    pub allowed_requests: u64,
    pub blocked_requests: u64,
    pub monitored_flags: u64,
    pub rate_limited_requests: u64,
    pub upstream_errors: u64,
    pub avg_inspection_latency_us: f64,
    pub threats_by_category: HashMap<ThreatCategory, u64>,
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
            rate_limited_requests: rate_limited,
            upstream_errors: self.upstream_errors.load(Ordering::Relaxed),
            avg_inspection_latency_us: avg_latency,
            threats_by_category,
        }
    }
}
