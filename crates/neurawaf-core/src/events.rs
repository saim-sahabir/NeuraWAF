use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::RwLock;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::models::{Decision, InspectionRequest, ThreatFinding, Verdict};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityEvent {
    pub request_id: String,
    pub timestamp: DateTime<Utc>,
    pub client_ip: IpAddr,
    pub method: String,
    pub path: String,
    pub query: Option<String>,
    pub decision: Decision,
    pub combined_score: f32,
    pub rule_score: f32,
    pub ai_score: f32,
    pub findings: Vec<ThreatFinding>,
    pub ai_reasoning: String,
    pub ai_signals: Vec<String>,
    pub latency_us: u64,
}

impl SecurityEvent {
    pub fn from_verdict(req: &InspectionRequest, verdict: &Verdict) -> Self {
        Self {
            request_id: verdict.request_id.clone(),
            timestamp: req.timestamp,
            client_ip: req.client_ip,
            method: req.method.clone(),
            path: req.path.clone(),
            query: req.query.clone(),
            decision: verdict.decision,
            combined_score: verdict.combined_score,
            rule_score: verdict.rule_score,
            ai_score: verdict.ai_score,
            findings: verdict.findings.clone(),
            ai_reasoning: verdict.ai_assessment.reasoning.clone(),
            ai_signals: verdict.ai_assessment.signals.clone(),
            latency_us: verdict.latency_us,
        }
    }

    pub fn synthetic(
        request_id: String,
        client_ip: IpAddr,
        method: String,
        path: String,
        query: Option<String>,
        decision: Decision,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            request_id,
            timestamp: Utc::now(),
            client_ip,
            method,
            path,
            query,
            decision,
            combined_score: if decision == Decision::Block {
                1.0
            } else {
                0.0
            },
            rule_score: 0.0,
            ai_score: 0.0,
            findings: Vec::new(),
            ai_reasoning: reason.into(),
            ai_signals: Vec::new(),
            latency_us: 0,
        }
    }
}

/// Thread-safe bounded ring buffer holding recent security telemetry events.
pub struct EventLog {
    capacity: usize,
    events: RwLock<VecDeque<SecurityEvent>>,
}

impl EventLog {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            events: RwLock::new(VecDeque::with_capacity(cap)),
        }
    }

    pub fn push(&self, event: SecurityEvent) {
        if let Ok(mut guard) = self.events.write() {
            if guard.len() >= self.capacity {
                guard.pop_back();
            }
            guard.push_front(event);
        }
    }

    pub fn list(&self, limit: usize, decision_filter: Option<Decision>) -> Vec<SecurityEvent> {
        let max_items = limit.clamp(1, self.capacity);
        match self.events.read() {
            Ok(guard) => guard
                .iter()
                .filter(|e| match decision_filter {
                    None => true,
                    Some(d) => e.decision == d,
                })
                .take(max_items)
                .cloned()
                .collect(),
            Err(_) => Vec::new(),
        }
    }

    pub fn clear(&self) {
        if let Ok(mut guard) = self.events.write() {
            guard.clear();
        }
    }

    /// Hydrates the ring buffer from persisted storage (newest-first slice).
    pub fn seed(&self, events: Vec<SecurityEvent>) {
        if let Ok(mut guard) = self.events.write() {
            guard.clear();
            for ev in events.into_iter().take(self.capacity) {
                guard.push_back(ev);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[test]
    fn ring_buffer_evicts_oldest_and_filters() {
        let log = EventLog::new(3);
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        for i in 0..5 {
            let dec = if i % 2 == 0 {
                Decision::Allow
            } else {
                Decision::Block
            };
            log.push(SecurityEvent::synthetic(
                format!("req-{i}"),
                ip,
                "GET".into(),
                format!("/p/{i}"),
                None,
                dec,
                "test",
            ));
        }

        let all = log.list(10, None);
        assert_eq!(all.len(), 3);
        assert_eq!(all[0].request_id, "req-4");
        assert_eq!(all[2].request_id, "req-2");

        let blocked = log.list(10, Some(Decision::Block));
        assert_eq!(blocked.len(), 1);
        assert_eq!(blocked[0].request_id, "req-3");
    }
}
