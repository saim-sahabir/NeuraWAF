use chrono::{DateTime, Utc};
use dashmap::DashMap;
use neurawaf_core::models::InspectionRequest;
use serde::Serialize;

use crate::shannon_entropy;

const DEFAULT_MIN_SAMPLES: u64 = 10;
const DEFAULT_MAX_ENDPOINTS: usize = 2_000;

#[derive(Debug, Clone, Default)]
pub struct BaselineSignal {
    pub logit_boost: f32,
    pub signals: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EndpointBaselineSummary {
    pub method: String,
    pub path_template: String,
    pub sample_count: u64,
    pub mean_payload_bytes: f64,
    pub std_payload_bytes: f64,
    pub mean_entropy: f64,
    pub active: bool,
    pub last_updated: DateTime<Utc>,
}

#[derive(Debug, Clone, Default)]
struct WelfordStats {
    count: u64,
    mean: f64,
    m2: f64,
}

impl WelfordStats {
    fn update(&mut self, value: f64) {
        self.count += 1;
        let delta = value - self.mean;
        self.mean += delta / self.count as f64;
        let delta2 = value - self.mean;
        self.m2 += delta * delta2;
    }

    fn std_dev(&self) -> f64 {
        if self.count < 2 {
            return 0.0;
        }
        (self.m2 / (self.count - 1) as f64).max(0.0).sqrt()
    }

    fn upper_z_score(&self, value: f64, min_std: f64) -> f64 {
        if value <= self.mean {
            return 0.0;
        }
        let std = self.std_dev().max(min_std);
        (value - self.mean) / std
    }
}

#[derive(Debug, Clone)]
struct EndpointStats {
    size: WelfordStats,
    entropy: WelfordStats,
    last_updated: DateTime<Utc>,
}

impl EndpointStats {
    fn new() -> Self {
        Self {
            size: WelfordStats::default(),
            entropy: WelfordStats::default(),
            last_updated: Utc::now(),
        }
    }
}

/// Online streaming traffic baseline learner using Welford's algorithm.
///
/// Learns normal payload size and Shannon entropy distributions per `(method, normalized_path)`
/// exclusively from clean, low-risk traffic to prevent adversarial baseline poisoning.
#[derive(Debug)]
pub struct AdaptiveBaseline {
    min_samples: u64,
    max_endpoints: usize,
    endpoints: DashMap<(String, String), EndpointStats>,
}

impl Default for AdaptiveBaseline {
    fn default() -> Self {
        Self::new()
    }
}

impl AdaptiveBaseline {
    pub fn new() -> Self {
        Self::with_params(DEFAULT_MIN_SAMPLES, DEFAULT_MAX_ENDPOINTS)
    }

    pub fn with_params(min_samples: u64, max_endpoints: usize) -> Self {
        Self {
            min_samples: min_samples.max(2),
            max_endpoints: max_endpoints.max(16),
            endpoints: DashMap::new(),
        }
    }

    pub fn evaluate(&self, req: &InspectionRequest) -> BaselineSignal {
        let key = endpoint_key(req);
        let Some(entry) = self.endpoints.get(&key) else {
            return BaselineSignal::default();
        };
        if entry.size.count < self.min_samples {
            return BaselineSignal::default();
        }

        let (payload_len, entropy) = extract_features(req);
        let mut boost: f32 = 0.0;
        let mut signals = Vec::new();

        // Require meaningful absolute size before firing a size Z-score anomaly.
        let min_size_std = (entry.size.mean * 0.15).max(32.0);
        let size_z = entry.size.upper_z_score(payload_len as f64, min_size_std);
        if payload_len >= 128 && size_z > 3.5 {
            boost += ((size_z as f32 - 3.0) * 0.55).clamp(0.7, 2.8);
            signals.push(format!("baseline_size_anomaly=z{size_z:.1}"));
        }

        // Require enough bytes for stable Shannon entropy estimation.
        let entropy_z = entry.entropy.upper_z_score(entropy as f64, 0.35);
        if payload_len >= 48 && entropy > 4.2 && entropy_z > 3.5 {
            boost += ((entropy_z as f32 - 3.0) * 0.65).clamp(0.7, 2.6);
            signals.push(format!("baseline_entropy_anomaly=z{entropy_z:.1}"));
        }

        BaselineSignal {
            logit_boost: boost.min(4.0),
            signals,
        }
    }

    /// Updates the endpoint baseline with a verified clean, low-risk request.
    pub fn observe_clean(&self, req: &InspectionRequest) {
        let key = endpoint_key(req);
        if !self.endpoints.contains_key(&key) && self.endpoints.len() >= self.max_endpoints {
            self.evict_oldest();
        }

        let (payload_len, entropy) = extract_features(req);
        let mut entry = self.endpoints.entry(key).or_insert_with(EndpointStats::new);
        entry.size.update(payload_len as f64);
        entry.entropy.update(entropy as f64);
        entry.last_updated = Utc::now();
    }

    pub fn snapshot(&self, limit: usize) -> Vec<EndpointBaselineSummary> {
        let mut rows: Vec<EndpointBaselineSummary> = self
            .endpoints
            .iter()
            .map(|entry| {
                let (method, path_template) = entry.key();
                let stats = entry.value();
                EndpointBaselineSummary {
                    method: method.clone(),
                    path_template: path_template.clone(),
                    sample_count: stats.size.count,
                    mean_payload_bytes: (stats.size.mean * 10.0).round() / 10.0,
                    std_payload_bytes: (stats.size.std_dev() * 10.0).round() / 10.0,
                    mean_entropy: (stats.entropy.mean * 100.0).round() / 100.0,
                    active: stats.size.count >= self.min_samples,
                    last_updated: stats.last_updated,
                }
            })
            .collect();

        rows.sort_by(|a, b| {
            b.sample_count
                .cmp(&a.sample_count)
                .then_with(|| a.path_template.cmp(&b.path_template))
        });
        rows.truncate(limit);
        rows
    }

    fn evict_oldest(&self) {
        let oldest_key = self
            .endpoints
            .iter()
            .min_by_key(|entry| entry.value().last_updated)
            .map(|entry| entry.key().clone());
        if let Some(key) = oldest_key {
            self.endpoints.remove(&key);
        }
    }
}

/// Normalizes dynamic path parameters (numeric IDs, UUIDs, long hex tokens) to `:id`.
pub fn normalize_path_template(path: &str) -> String {
    let trimmed = path.split('?').next().unwrap_or(path);
    let segments: Vec<&str> = trimmed
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|seg| {
            if is_dynamic_id_segment(seg) {
                ":id"
            } else {
                seg
            }
        })
        .collect();

    if segments.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", segments.join("/"))
    }
}

fn is_dynamic_id_segment(seg: &str) -> bool {
    if seg.is_empty() {
        return false;
    }
    if seg.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    // UUID (with or without hyphens)
    if seg.len() == 36
        && seg.bytes().filter(|&b| b == b'-').count() == 4
        && seg.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
    {
        return true;
    }
    // Long hex token / Mongo ObjectId / SHA prefix
    if seg.len() >= 16 && seg.bytes().all(|b| b.is_ascii_hexdigit()) {
        return true;
    }
    false
}

fn endpoint_key(req: &InspectionRequest) -> (String, String) {
    (
        req.method.to_ascii_uppercase(),
        normalize_path_template(&req.path),
    )
}

fn extract_features(req: &InspectionRequest) -> (usize, f32) {
    let query = req.query.as_deref().unwrap_or("");
    let total_len = query.len() + req.body.len();
    let entropy = if total_len == 0 {
        0.0
    } else if query.is_empty() {
        shannon_entropy(&req.body)
    } else if req.body.is_empty() {
        shannon_entropy(query)
    } else {
        let mut combined = String::with_capacity(total_len);
        combined.push_str(query);
        combined.push_str(&req.body);
        shannon_entropy(&combined)
    };
    (total_len, entropy)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr};

    use super::*;

    fn make_req(method: &str, path: &str, body: &str) -> InspectionRequest {
        InspectionRequest::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            method,
            path,
            None,
            HashMap::new(),
            body,
        )
    }

    #[test]
    fn normalizes_numeric_uuid_and_hex_segments() {
        assert_eq!(
            normalize_path_template("/api/v1/users/42"),
            "/api/v1/users/:id"
        );
        assert_eq!(
            normalize_path_template("/orders/550e8400-e29b-41d4-a716-446655440000/items/99"),
            "/orders/:id/items/:id"
        );
        assert_eq!(
            normalize_path_template("/blobs/507f1f77bcf86cd799439011"),
            "/blobs/:id"
        );
        assert_eq!(normalize_path_template("/"), "/");
    }

    #[test]
    fn learns_endpoint_baseline_and_flags_payload_spike() {
        let baseline = AdaptiveBaseline::new();

        // Warm-up with 12 normal small JSON requests across normalized IDs
        for id in 1..=12 {
            let req = make_req(
                "POST",
                &format!("/api/v1/items/{id}"),
                r#"{"name":"widget","qty":1}"#,
            );
            assert_eq!(baseline.evaluate(&req).logit_boost, 0.0);
            baseline.observe_clean(&req);
        }

        let snap = baseline.snapshot(10);
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].path_template, "/api/v1/items/:id");
        assert_eq!(snap[0].sample_count, 12);
        assert!(snap[0].active);

        // Normal request still produces zero anomaly boost
        let normal = make_req("POST", "/api/v1/items/999", r#"{"name":"gadget","qty":2}"#);
        let normal_sig = baseline.evaluate(&normal);
        assert_eq!(normal_sig.logit_boost, 0.0);

        // Massive anomalous payload spikes size Z-score
        let spike_body = "A".repeat(2048);
        let spike = make_req("POST", "/api/v1/items/999", &spike_body);
        let spike_sig = baseline.evaluate(&spike);
        assert!(
            spike_sig.logit_boost > 1.0,
            "expected positive baseline anomaly boost, got {:?}",
            spike_sig
        );
        assert!(spike_sig
            .signals
            .iter()
            .any(|s| s.starts_with("baseline_size_anomaly=")));
    }
}
