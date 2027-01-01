use std::collections::VecDeque;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use neurawaf_core::config::RateLimitConfig;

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
}
