use std::collections::HashMap;
use std::net::IpAddr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreatCategory {
    SqlInjection,
    Xss,
    PathTraversal,
    CommandInjection,
    Ssrf,
    ScannerProbe,
    StatisticalAnomaly,
    AiSemantic,
    PromptInjection,
    BehavioralBot,
    CustomRule,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Allow,
    MonitorFlag,
    Challenged,
    Block,
    RateLimited,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RuleTarget {
    #[default]
    Payload,
    Path,
    Query,
    Body,
    UserAgent,
    Headers,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CustomRuleAction {
    #[default]
    Block,
    Score,
    Allow,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomRule {
    pub id: String,
    pub name: String,
    pub description: String,
    pub category: ThreatCategory,
    pub target: RuleTarget,
    pub pattern: String,
    pub severity: f32,
    pub action: CustomRuleAction,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InspectionRequest {
    pub request_id: String,
    pub client_ip: IpAddr,
    pub method: String,
    pub path: String,
    pub query: Option<String>,
    pub headers: HashMap<String, String>,
    pub body: String,
    pub timestamp: DateTime<Utc>,
}

impl InspectionRequest {
    pub fn new(
        client_ip: IpAddr,
        method: impl Into<String>,
        path: impl Into<String>,
        query: Option<String>,
        headers: HashMap<String, String>,
        body: impl Into<String>,
    ) -> Self {
        Self {
            request_id: Uuid::new_v4().to_string(),
            client_ip,
            method: method.into(),
            path: path.into(),
            query,
            headers,
            body: body.into(),
            timestamp: Utc::now(),
        }
    }

    /// Returns the combined inspectable HTTP payload surface (path, query, and body).
    pub fn inspectable_payload(&self) -> String {
        let mut combined = String::with_capacity(
            self.path.len() + self.query.as_ref().map_or(0, String::len) + self.body.len() + 2,
        );
        combined.push_str(&self.path);
        if let Some(q) = &self.query {
            if !q.is_empty() {
                combined.push('?');
                combined.push_str(q);
            }
        }
        if !self.body.is_empty() {
            combined.push('\n');
            combined.push_str(&self.body);
        }
        combined
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatFinding {
    pub rule_id: String,
    pub category: ThreatCategory,
    pub severity: f32,
    pub description: String,
    pub location: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiAssessment {
    pub analyzer: String,
    pub score: f32,
    pub category: Option<ThreatCategory>,
    pub reasoning: String,
    pub signals: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Verdict {
    pub request_id: String,
    pub decision: Decision,
    pub combined_score: f32,
    pub rule_score: f32,
    pub ai_score: f32,
    pub findings: Vec<ThreatFinding>,
    pub ai_assessment: AiAssessment,
    pub latency_us: u64,
}
