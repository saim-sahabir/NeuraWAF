use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::RwLock;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use neurawaf_core::config::{PathRateLimitRule, RateLimitConfig};
use uuid::Uuid;

#[derive(Debug, Clone, Copy)]
pub struct RateLimitStatus {
    pub allowed: bool,
    pub remaining: u32,
    pub retry_after_secs: u64,
}

/// Lock-free per-IP sliding-window rate limiter backed by `DashMap`.
pub struct IpRateLimiter {
    enabled: bool,
    limit: u32,
    window: Duration,
    buckets: DashMap<IpAddr, VecDeque<Instant>>,
}

impl IpRateLimiter {
    pub fn new(config: &RateLimitConfig) -> Self {
        Self {
            enabled: config.enabled,
            limit: config.requests_per_window,
            window: Duration::from_secs(config.window_secs.max(1)),
            buckets: DashMap::new(),
        }
    }

    pub fn check(&self, ip: IpAddr) -> RateLimitStatus {
        if !self.enabled || self.limit == 0 {
            return RateLimitStatus {
                allowed: true,
                remaining: self.limit,
                retry_after_secs: 0,
            };
        }

        let now = Instant::now();
        let mut entry = self.buckets.entry(ip).or_default();

        while let Some(&oldest) = entry.front() {
            if now.duration_since(oldest) >= self.window {
                entry.pop_front();
            } else {
                break;
            }
        }

        if entry.len() >= self.limit as usize {
            let retry_after_secs = entry
                .front()
                .map(|&oldest| {
                    self.window
                        .saturating_sub(now.duration_since(oldest))
                        .as_secs()
                        .max(1)
                })
                .unwrap_or(1);

            return RateLimitStatus {
                allowed: false,
                remaining: 0,
                retry_after_secs,
            };
        }

        entry.push_back(now);
        let remaining = self.limit.saturating_sub(entry.len() as u32);

        RateLimitStatus {
            allowed: true,
            remaining,
            retry_after_secs: 0,
        }
    }
}

/// Hot-reloadable per-path / per-method sliding-window rate limiter.
/// When multiple rules match a request, the rule with the longest `path_prefix` wins.
pub struct PathRateLimiter {
    rules: RwLock<Vec<PathRateLimitRule>>,
    buckets: DashMap<(String, IpAddr), VecDeque<Instant>>,
}

impl PathRateLimiter {
    pub fn new(initial: Vec<PathRateLimitRule>) -> Self {
        let mut normalized = Vec::with_capacity(initial.len());
        for rule in initial {
            if let Ok(clean) = normalize_rule(rule) {
                normalized.push(clean);
            }
        }
        sort_rules(&mut normalized);
        Self {
            rules: RwLock::new(normalized),
            buckets: DashMap::new(),
        }
    }

    pub fn list(&self) -> Vec<PathRateLimitRule> {
        self.rules.read().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn replace_all(&self, rules: Vec<PathRateLimitRule>) {
        let mut normalized = Vec::with_capacity(rules.len());
        for rule in rules {
            if let Ok(clean) = normalize_rule(rule) {
                normalized.push(clean);
            }
        }
        sort_rules(&mut normalized);
        let active_ids: std::collections::HashSet<String> =
            normalized.iter().map(|r| r.id.clone()).collect();
        if let Ok(mut guard) = self.rules.write() {
            *guard = normalized;
        }
        self.buckets
            .retain(|(rule_id, _), _| active_ids.contains(rule_id));
    }

    pub fn upsert(&self, rule: PathRateLimitRule) -> Result<PathRateLimitRule, String> {
        let clean = normalize_rule(rule)?;
        if let Ok(mut guard) = self.rules.write() {
            if let Some(existing) = guard.iter_mut().find(|r| r.id == clean.id) {
                *existing = clean.clone();
            } else {
                guard.push(clean.clone());
            }
            sort_rules(&mut guard);
        }
        Ok(clean)
    }

    pub fn set_enabled(&self, id: &str, enabled: bool) -> Result<PathRateLimitRule, String> {
        let mut guard = self
            .rules
            .write()
            .map_err(|_| "path rate limiter lock poisoned".to_string())?;
        let target = guard
            .iter_mut()
            .find(|r| r.id == id)
            .ok_or_else(|| format!("rate-limit rule '{id}' not found"))?;
        target.enabled = enabled;
        Ok(target.clone())
    }

    pub fn delete(&self, id: &str) -> bool {
        let removed = if let Ok(mut guard) = self.rules.write() {
            let before = guard.len();
            guard.retain(|r| r.id != id);
            guard.len() < before
        } else {
            false
        };
        if removed {
            self.buckets.retain(|(rule_id, _), _| rule_id != id);
        }
        removed
    }

    /// Evaluates the most specific matching per-path rate-limit rule for `(ip, method, path)`.
    /// Returns `None` if no enabled rule matches.
    pub fn check(
        &self,
        ip: IpAddr,
        method: &str,
        path: &str,
    ) -> Option<(PathRateLimitRule, RateLimitStatus)> {
        let matched = {
            let guard = self.rules.read().ok()?;
            guard
                .iter()
                .find(|rule| rule.matches(method, path))
                .cloned()?
        };

        let window = Duration::from_secs(matched.window_secs.max(1));
        let now = Instant::now();
        let mut entry = self.buckets.entry((matched.id.clone(), ip)).or_default();

        while let Some(&oldest) = entry.front() {
            if now.duration_since(oldest) >= window {
                entry.pop_front();
            } else {
                break;
            }
        }

        if entry.len() >= matched.requests_per_window as usize {
            let retry_after_secs = entry
                .front()
                .map(|&oldest| {
                    window
                        .saturating_sub(now.duration_since(oldest))
                        .as_secs()
                        .max(1)
                })
                .unwrap_or(1);

            return Some((
                matched,
                RateLimitStatus {
                    allowed: false,
                    remaining: 0,
                    retry_after_secs,
                },
            ));
        }

        entry.push_back(now);
        let remaining = matched
            .requests_per_window
            .saturating_sub(entry.len() as u32);
        Some((
            matched,
            RateLimitStatus {
                allowed: true,
                remaining,
                retry_after_secs: 0,
            },
        ))
    }
}

fn normalize_rule(mut rule: PathRateLimitRule) -> Result<PathRateLimitRule, String> {
    rule.path_prefix = rule.path_prefix.trim().to_string();
    rule.name = rule.name.trim().to_string();
    rule.methods = rule
        .methods
        .into_iter()
        .map(|m| m.trim().to_ascii_uppercase())
        .filter(|m| !m.is_empty())
        .collect();
    if rule.id.trim().is_empty() {
        let short = &Uuid::new_v4().simple().to_string()[..8].to_ascii_uppercase();
        rule.id = format!("RL-{short}");
    } else {
        rule.id = rule.id.trim().to_string();
    }
    if rule.name.is_empty() {
        rule.name = rule.path_prefix.clone();
    }
    rule.validate().map_err(|e| e.to_string())?;
    Ok(rule)
}

fn sort_rules(rules: &mut [PathRateLimitRule]) {
    rules.sort_by(|a, b| {
        b.path_prefix
            .len()
            .cmp(&a.path_prefix.len())
            .then_with(|| a.id.cmp(&b.id))
    });
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::*;

    #[test]
    fn enforces_per_ip_sliding_window() {
        let limiter = IpRateLimiter::new(&RateLimitConfig {
            enabled: true,
            requests_per_window: 2,
            window_secs: 60,
        });
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));

        assert!(limiter.check(ip).allowed);
        assert!(limiter.check(ip).allowed);
        let third = limiter.check(ip);
        assert!(!third.allowed);
        assert!(third.retry_after_secs >= 1);
    }

    #[test]
    fn path_rate_limiter_matches_longest_prefix_and_methods() {
        let limiter = PathRateLimiter::new(vec![
            PathRateLimitRule {
                id: "RL-API".to_string(),
                name: "API General".to_string(),
                path_prefix: "/api".to_string(),
                methods: vec![],
                requests_per_window: 5,
                window_secs: 60,
                enabled: true,
            },
            PathRateLimitRule {
                id: "RL-LOGIN".to_string(),
                name: "Login POST".to_string(),
                path_prefix: "/api/login".to_string(),
                methods: vec!["POST".to_string()],
                requests_per_window: 1,
                window_secs: 60,
                enabled: true,
            },
        ]);
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9));

        // POST /api/login matches tighter RL-LOGIN (1 req / 60s)
        let (r1, s1) = limiter.check(ip, "POST", "/api/login").unwrap();
        assert_eq!(r1.id, "RL-LOGIN");
        assert!(s1.allowed);

        let (r2, s2) = limiter.check(ip, "POST", "/api/login").unwrap();
        assert_eq!(r2.id, "RL-LOGIN");
        assert!(!s2.allowed);

        // GET /api/login skips POST-only RL-LOGIN and falls back to RL-API
        let (r3, s3) = limiter.check(ip, "GET", "/api/login").unwrap();
        assert_eq!(r3.id, "RL-API");
        assert!(s3.allowed);

        // Unmatched path returns None
        assert!(limiter.check(ip, "GET", "/health").is_none());
    }
}
