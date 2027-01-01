use std::collections::{HashSet, VecDeque};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use dashmap::DashMap;
use neurawaf_core::models::InspectionRequest;
use serde::Serialize;

use crate::baseline::normalize_path_template;

const ROLLING_WINDOW: Duration = Duration::from_secs(300); // 5 minutes
const BURST_WINDOW: Duration = Duration::from_secs(10);
const OFFENSE_HALF_LIFE_SECS: f32 = 600.0; // 10 minutes
const MAX_TRACKED_IPS: usize = 4_096;
const MAX_UNIQUE_PATHS_PER_IP: usize = 64;
const MAX_BURST_TIMESTAMPS: usize = 64;

const AUTOMATED_UA_MARKERS: &[&str] = &[
    "headlesschrome",
    "phantomjs",
    "scrapy",
    "python-requests",
    "libwww-perl",
    "zgrab",
    "censys",
    "masscan",
    "httpx",
    "go-http-client",
];

#[derive(Debug, Clone, Default)]
pub struct BehaviorSignal {
    pub logit_boost: f32,
    pub risk_score: f32,
    pub signals: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct IpRiskSummary {
    pub client_ip: String,
    pub risk_score: f32,
    pub request_count: u64,
    pub offense_count: u64,
    pub unique_paths: usize,
    pub signals: Vec<String>,
    pub last_seen: DateTime<Utc>,
}

#[derive(Debug, Clone)]
struct IpBehaviorState {
    window_start: Instant,
    request_count: u64,
    offense_count: u64,
    reputation_risk: f32,
    unique_paths: HashSet<String>,
    recent_timestamps: VecDeque<Instant>,
    last_seen_instant: Instant,
    last_seen: DateTime<Utc>,
    last_signals: Vec<String>,
    last_risk_score: f32,
}

impl IpBehaviorState {
    fn new(now: Instant) -> Self {
        Self {
            window_start: now,
            request_count: 0,
            offense_count: 0,
            reputation_risk: 0.0,
            unique_paths: HashSet::new(),
            recent_timestamps: VecDeque::new(),
            last_seen_instant: now,
            last_seen: Utc::now(),
            last_signals: Vec::new(),
            last_risk_score: 0.0,
        }
    }

    fn decayed_reputation(&self, now: Instant) -> f32 {
        let elapsed = now
            .saturating_duration_since(self.last_seen_instant)
            .as_secs_f32();
        let decay = 0.5_f32.powf(elapsed / OFFENSE_HALF_LIFE_SECS);
        (self.reputation_risk * decay).clamp(0.0, 1.0)
    }

    fn roll_windows(&mut self, now: Instant) {
        self.reputation_risk = self.decayed_reputation(now);
        if now.saturating_duration_since(self.window_start) >= ROLLING_WINDOW {
            self.window_start = now;
            self.request_count = 0;
            self.unique_paths.clear();
        }
        while let Some(&front) = self.recent_timestamps.front() {
            if now.saturating_duration_since(front) > BURST_WINDOW {
                self.recent_timestamps.pop_front();
            } else {
                break;
            }
        }
    }
}

/// Concurrent per-IP behavioral bot profiler and cross-request offense memory.
///
/// Detects automated scanning breadth (many distinct endpoints), rapid burst cadence,
/// headless/scraper client signatures, and repeat offenders whose risk persists across
/// subsequent requests with exponential decay.
#[derive(Debug)]
pub struct BehavioralProfiler {
    profiles: DashMap<IpAddr, IpBehaviorState>,
    max_tracked_ips: usize,
}

impl Default for BehavioralProfiler {
    fn default() -> Self {
        Self::new()
    }
}

impl BehavioralProfiler {
    pub fn new() -> Self {
        Self {
            profiles: DashMap::new(),
            max_tracked_ips: MAX_TRACKED_IPS,
        }
    }

    /// Evaluates behavioral risk for `req`. When `observe` is true, records the request in
    /// the client's rolling profile; when false (dry-run playground), inspects without mutating.
    pub fn evaluate(&self, req: &InspectionRequest, observe: bool) -> BehaviorSignal {
        let now = Instant::now();
        let normalized_path = normalize_path_template(&req.path);
        let ua_lower = extract_user_agent_lower(req);

        if observe {
            if !self.profiles.contains_key(&req.client_ip)
                && self.profiles.len() >= self.max_tracked_ips
            {
                self.evict_oldest();
            }
            let mut state = self
                .profiles
                .entry(req.client_ip)
                .or_insert_with(|| IpBehaviorState::new(now));
            state.roll_windows(now);
            state.request_count += 1;
            if state.unique_paths.len() < MAX_UNIQUE_PATHS_PER_IP {
                state.unique_paths.insert(normalized_path);
            }
            if state.recent_timestamps.len() >= MAX_BURST_TIMESTAMPS {
                state.recent_timestamps.pop_front();
            }
            state.recent_timestamps.push_back(now);
            state.last_seen_instant = now;
            state.last_seen = Utc::now();

            let sig = compute_signal(
                state.reputation_risk,
                state.request_count,
                state.unique_paths.len(),
                state.recent_timestamps.len(),
                &ua_lower,
            );
            state.last_signals = sig.signals.clone();
            state.last_risk_score = sig.risk_score;
            sig
        } else {
            let (rep, req_count, unique_paths, burst_count) =
                if let Some(state) = self.profiles.get(&req.client_ip) {
                    let burst = state
                        .recent_timestamps
                        .iter()
                        .filter(|ts| now.saturating_duration_since(**ts) <= BURST_WINDOW)
                        .count();
                    (
                        state.decayed_reputation(now),
                        state.request_count,
                        state.unique_paths.len(),
                        burst,
                    )
                } else {
                    (0.0, 1, 1, 1)
                };

            compute_signal(rep, req_count, unique_paths, burst_count, &ua_lower)
        }
    }

    /// Records a blocked or flagged security offense against `ip`, escalating its cross-request
    /// reputation risk memory.
    pub fn record_offense(&self, ip: IpAddr, combined_score: f32) {
        let now = Instant::now();
        if !self.profiles.contains_key(&ip) && self.profiles.len() >= self.max_tracked_ips {
            self.evict_oldest();
        }
        let mut state = self
            .profiles
            .entry(ip)
            .or_insert_with(|| IpBehaviorState::new(now));
        state.roll_windows(now);
        state.offense_count += 1;
        let increment = (combined_score.clamp(0.25, 1.0) * 0.45).max(0.20);
        state.reputation_risk = (state.reputation_risk + increment).clamp(0.0, 1.0);
        state.last_risk_score = state.last_risk_score.max(state.reputation_risk);
        state.last_seen_instant = now;
        state.last_seen = Utc::now();
        let rep = state.reputation_risk;
        let mem_sig = format!("prior_offense_memory={rep:.2}");
        if let Some(existing) = state
            .last_signals
            .iter_mut()
            .find(|s| s.starts_with("prior_offense_memory="))
        {
            *existing = mem_sig;
        } else {
            state.last_signals.push(mem_sig);
        }
    }

    /// Returns the highest-risk tracked client IP profiles.
    pub fn top_risky_profiles(&self, limit: usize) -> Vec<IpRiskSummary> {
        let now = Instant::now();
        let mut rows: Vec<IpRiskSummary> = self
            .profiles
            .iter()
            .filter_map(|entry| {
                let state = entry.value();
                let decayed_rep = state.decayed_reputation(now);
                let effective_risk = state.last_risk_score.max(decayed_rep).clamp(0.0, 1.0);
                if effective_risk < 0.15 && state.offense_count == 0 {
                    return None;
                }
                Some(IpRiskSummary {
                    client_ip: entry.key().to_string(),
                    risk_score: (effective_risk * 1000.0).round() / 1000.0,
                    request_count: state.request_count,
                    offense_count: state.offense_count,
                    unique_paths: state.unique_paths.len(),
                    signals: state.last_signals.clone(),
                    last_seen: state.last_seen,
                })
            })
            .collect();

        rows.sort_by(|a, b| {
            b.risk_score
                .total_cmp(&a.risk_score)
                .then_with(|| b.offense_count.cmp(&a.offense_count))
                .then_with(|| b.request_count.cmp(&a.request_count))
        });
        rows.truncate(limit);
        rows
    }

    /// Clears behavioral risk state for a specific client IP.
    pub fn reset_ip(&self, ip: IpAddr) -> bool {
        self.profiles.remove(&ip).is_some()
    }

    fn evict_oldest(&self) {
        let oldest_ip = self
            .profiles
            .iter()
            .min_by_key(|entry| entry.value().last_seen_instant)
            .map(|entry| *entry.key());
        if let Some(ip) = oldest_ip {
            self.profiles.remove(&ip);
        }
    }
}

fn compute_signal(
    reputation_risk: f32,
    request_count: u64,
    unique_paths: usize,
    burst_count: usize,
    ua_lower: &str,
) -> BehaviorSignal {
    let mut logit_boost: f32 = 0.0;
    let mut signals = Vec::new();

    if reputation_risk >= 0.20 {
        logit_boost += (reputation_risk * 3.6).min(3.4);
        signals.push(format!("prior_offense_memory={reputation_risk:.2}"));
    }

    if unique_paths >= 12 {
        let excess = (unique_paths - 11) as f32;
        logit_boost += (1.15 + excess * 0.16).min(2.7);
        signals.push(format!("endpoint_scan_breadth={unique_paths}"));
    }

    if burst_count >= 20 {
        let excess = (burst_count - 19) as f32;
        logit_boost += (1.0 + excess * 0.08).min(2.2);
        signals.push(format!("rapid_burst_cadence={burst_count}/10s"));
    }

    if !ua_lower.is_empty() && AUTOMATED_UA_MARKERS.iter().any(|m| ua_lower.contains(m)) {
        logit_boost += 1.25;
        signals.push("automated_client_ua".to_string());
    } else if ua_lower.is_empty() && (unique_paths >= 6 || request_count >= 15) {
        logit_boost += 0.65;
        signals.push("missing_user_agent_sweep".to_string());
    }

    let risk_score = reputation_risk
        .max((logit_boost / 4.2).clamp(0.0, 1.0))
        .clamp(0.0, 1.0);

    BehaviorSignal {
        logit_boost: logit_boost.min(5.0),
        risk_score,
        signals,
    }
}

fn extract_user_agent_lower(req: &InspectionRequest) -> String {
    req.headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
        .map(|(_, v)| v.trim().to_ascii_lowercase())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::net::Ipv4Addr;

    use super::*;

    fn req_from(ip: IpAddr, path: &str, ua: Option<&str>) -> InspectionRequest {
        let mut headers = HashMap::new();
        if let Some(agent) = ua {
            headers.insert("user-agent".to_string(), agent.to_string());
        }
        InspectionRequest::new(ip, "GET", path, None, headers, "")
    }

    #[test]
    fn detects_endpoint_scan_breadth_and_automated_ua() {
        let profiler = BehavioralProfiler::new();
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42));

        let mut last = BehaviorSignal::default();
        for i in 0..14 {
            let r = req_from(
                ip,
                &format!("/probe-endpoint-{i}"),
                Some("HeadlessChrome/120"),
            );
            last = profiler.evaluate(&r, true);
        }

        assert!(
            last.logit_boost >= 2.0,
            "expected scan breadth + headless UA boost, got {:?}",
            last
        );
        assert!(last
            .signals
            .iter()
            .any(|s| s.starts_with("endpoint_scan_breadth=")));
        assert!(last.signals.iter().any(|s| s == "automated_client_ua"));

        let top = profiler.top_risky_profiles(10);
        assert_eq!(top.len(), 1);
        assert_eq!(top[0].client_ip, "198.51.100.42");
        assert!(top[0].unique_paths >= 12);
    }

    #[test]
    fn remembers_repeat_offenses_and_supports_reset() {
        let profiler = BehavioralProfiler::new();
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));

        profiler.record_offense(ip, 0.92);
        profiler.record_offense(ip, 0.88);

        // Even a benign-looking follow-up request carries prior offense memory
        let followup = req_from(ip, "/api/v1/profile", Some("Mozilla/5.0"));
        let sig = profiler.evaluate(&followup, true);
        assert!(sig.logit_boost >= 2.0);
        assert!(sig
            .signals
            .iter()
            .any(|s| s.starts_with("prior_offense_memory=")));

        assert!(profiler.reset_ip(ip));
        assert!(!profiler.reset_ip(ip));
        assert!(profiler.top_risky_profiles(10).is_empty());
    }
}
