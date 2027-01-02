use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use dashmap::DashMap;
use serde::Serialize;
use tracing::{debug, warn};

use crate::sites::SiteRouter;

const FAILURE_TRIP_THRESHOLD: u32 = 2;
const PASSIVE_RECOVERY_COOLDOWN: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, Serialize)]
pub struct UpstreamHealthSummary {
    pub url: String,
    pub healthy: bool,
    pub consecutive_failures: u32,
    pub total_requests: u64,
    pub total_errors: u64,
    pub last_latency_ms: Option<u64>,
    pub last_error: Option<String>,
    pub last_checked: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone)]
struct BackendState {
    healthy: bool,
    consecutive_failures: u32,
    total_requests: u64,
    total_errors: u64,
    last_latency_ms: Option<u64>,
    last_error: Option<String>,
    last_checked: Option<DateTime<Utc>>,
    unhealthy_since: Option<Instant>,
}

impl Default for BackendState {
    fn default() -> Self {
        Self {
            healthy: true,
            consecutive_failures: 0,
            total_requests: 0,
            total_errors: 0,
            last_latency_ms: None,
            last_error: None,
            last_checked: None,
            unhealthy_since: None,
        }
    }
}

/// Lock-free round-robin upstream load balancer with passive circuit-breaking failover
/// and optional active HTTP health checks.
pub struct UpstreamPool {
    backends: DashMap<String, BackendState>,
    rr_cursor: AtomicUsize,
}

impl Default for UpstreamPool {
    fn default() -> Self {
        Self::new()
    }
}

impl UpstreamPool {
    pub fn new() -> Self {
        Self {
            backends: DashMap::new(),
            rr_cursor: AtomicUsize::new(0),
        }
    }

    pub fn ensure_registered(&self, urls: &[String]) {
        for url in urls {
            let key = url.trim().trim_end_matches('/').to_string();
            if !key.is_empty() {
                self.backends.entry(key).or_default();
            }
        }
    }

    /// Returns candidate upstream URLs ordered for this request:
    /// healthy nodes first starting at a round-robin offset, followed by unhealthy nodes as
    /// last-resort fallback if every healthy node fails.
    pub fn select_ordered(&self, candidates: &[String]) -> Vec<String> {
        if candidates.len() <= 1 {
            return candidates.to_vec();
        }

        let now = Instant::now();
        let mut healthy = Vec::with_capacity(candidates.len());
        let mut unhealthy = Vec::new();

        for raw in candidates {
            let url = raw.trim().trim_end_matches('/').to_string();
            let is_healthy = match self.backends.get(&url) {
                Some(st) => {
                    if st.healthy {
                        true
                    } else if let Some(since) = st.unhealthy_since {
                        // Half-open passive recovery probe after cooldown expires
                        now.saturating_duration_since(since) >= PASSIVE_RECOVERY_COOLDOWN
                    } else {
                        false
                    }
                }
                None => true,
            };
            if is_healthy {
                healthy.push(url);
            } else {
                unhealthy.push(url);
            }
        }

        let mut ordered = Vec::with_capacity(candidates.len());
        if !healthy.is_empty() {
            let start = self.rr_cursor.fetch_add(1, Ordering::Relaxed) % healthy.len();
            for offset in 0..healthy.len() {
                ordered.push(healthy[(start + offset) % healthy.len()].clone());
            }
        }
        ordered.extend(unhealthy);
        ordered
    }

    pub fn record_success(&self, url: &str, latency_ms: u64) {
        let key = url.trim().trim_end_matches('/').to_string();
        let mut st = self.backends.entry(key).or_default();
        st.healthy = true;
        st.consecutive_failures = 0;
        st.total_requests += 1;
        st.last_latency_ms = Some(latency_ms);
        st.last_error = None;
        st.last_checked = Some(Utc::now());
        st.unhealthy_since = None;
    }

    pub fn record_failure(&self, url: &str, error_msg: &str, immediate_trip: bool) {
        let key = url.trim().trim_end_matches('/').to_string();
        let mut st = self.backends.entry(key).or_default();
        st.total_requests += 1;
        st.total_errors += 1;
        st.consecutive_failures += 1;
        st.last_error = Some(error_msg.to_string());
        st.last_checked = Some(Utc::now());
        if immediate_trip || st.consecutive_failures >= FAILURE_TRIP_THRESHOLD {
            st.healthy = false;
            st.unhealthy_since = Some(Instant::now());
        }
    }

    pub fn record_active_probe(&self, url: &str, ok: bool, latency_ms: u64, err: Option<String>) {
        let key = url.trim().trim_end_matches('/').to_string();
        let mut st = self.backends.entry(key).or_default();
        st.last_checked = Some(Utc::now());
        st.last_latency_ms = Some(latency_ms);
        if ok {
            st.healthy = true;
            st.consecutive_failures = 0;
            st.last_error = None;
            st.unhealthy_since = None;
        } else {
            st.consecutive_failures += 1;
            st.healthy = false;
            st.last_error = err;
            st.unhealthy_since = Some(Instant::now());
        }
    }

    /// Returns health summaries for all configured upstream URLs sorted by URL.
    pub fn snapshot(&self, configured_urls: &[String]) -> Vec<UpstreamHealthSummary> {
        let mut unique: Vec<String> = Vec::new();
        for raw in configured_urls {
            let clean = raw.trim().trim_end_matches('/').to_string();
            if !clean.is_empty() && !unique.contains(&clean) {
                unique.push(clean);
            }
        }
        unique.sort();

        unique
            .into_iter()
            .map(|url| {
                if let Some(st) = self.backends.get(&url) {
                    UpstreamHealthSummary {
                        url,
                        healthy: st.healthy,
                        consecutive_failures: st.consecutive_failures,
                        total_requests: st.total_requests,
                        total_errors: st.total_errors,
                        last_latency_ms: st.last_latency_ms,
                        last_error: st.last_error.clone(),
                        last_checked: st.last_checked,
                    }
                } else {
                    UpstreamHealthSummary {
                        url,
                        healthy: true,
                        consecutive_failures: 0,
                        total_requests: 0,
                        total_errors: 0,
                        last_latency_ms: None,
                        last_error: None,
                        last_checked: None,
                    }
                }
            })
            .collect()
    }
}

/// Spawns an asynchronous active HTTP health-check probe loop for all registered upstream backends.
pub fn spawn_active_health_checker(
    pool: Arc<UpstreamPool>,
    sites: Arc<SiteRouter>,
    probe_path: String,
    interval: Duration,
    client: reqwest::Client,
) {
    let normalized_path = if probe_path.starts_with('/') {
        probe_path
    } else {
        format!("/{probe_path}")
    };

    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval.max(Duration::from_secs(2)));
        loop {
            ticker.tick().await;
            let urls = sites.all_upstream_urls();
            for url in urls {
                let target = format!("{url}{normalized_path}");
                let started = Instant::now();
                match client
                    .get(&target)
                    .timeout(Duration::from_secs(3))
                    .send()
                    .await
                {
                    Ok(resp) => {
                        let elapsed_ms = started.elapsed().as_millis() as u64;
                        let ok = resp.status().is_success() || resp.status().is_redirection();
                        let err = (!ok).then(|| format!("HTTP {}", resp.status().as_u16()));
                        if !ok {
                            warn!(upstream = %url, status = %resp.status(), "Active upstream health check failed");
                        } else {
                            debug!(upstream = %url, latency_ms = elapsed_ms, "Active upstream health check passed");
                        }
                        pool.record_active_probe(&url, ok, elapsed_ms, err);
                    }
                    Err(e) => {
                        let elapsed_ms = started.elapsed().as_millis() as u64;
                        warn!(upstream = %url, error = %e, "Active upstream health check unreachable");
                        pool.record_active_probe(&url, false, elapsed_ms, Some(e.to_string()));
                    }
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_robins_healthy_backends_and_deprioritizes_failed_nodes() {
        let pool = UpstreamPool::new();
        let backends = vec![
            "http://127.0.0.1:4001".to_string(),
            "http://127.0.0.1:4002".to_string(),
            "http://127.0.0.1:4003".to_string(),
        ];
        pool.ensure_registered(&backends);

        let first = pool.select_ordered(&backends);
        let second = pool.select_ordered(&backends);
        let third = pool.select_ordered(&backends);
        assert_ne!(first[0], second[0]);
        assert_ne!(second[0], third[0]);

        // Trip node 2 as unhealthy -> never selected first while 1 & 3 are healthy
        pool.record_failure("http://127.0.0.1:4002", "connection refused", true);
        for _ in 0..6 {
            let pick = pool.select_ordered(&backends);
            assert_ne!(pick[0], "http://127.0.0.1:4002");
            assert_eq!(
                pick.last().map(String::as_str),
                Some("http://127.0.0.1:4002")
            );
        }

        let snap = pool.snapshot(&backends);
        assert_eq!(snap.len(), 3);
        let unhealthy_count = snap.iter().filter(|s| !s.healthy).count();
        assert_eq!(unhealthy_count, 1);

        // Active probe recovery restores node 2
        pool.record_active_probe("http://127.0.0.1:4002", true, 3, None);
        assert!(pool.snapshot(&backends).iter().all(|s| s.healthy));
    }
}
