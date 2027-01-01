use std::sync::{Arc, RwLock};
use std::time::Instant;

use neurawaf_ai::{build_analyzer, AiAnalyzer};
use neurawaf_core::config::{AiConfig, ConfigError, PolicyConfig, WafMode};
use neurawaf_core::models::{Decision, InspectionRequest, Verdict};
use neurawaf_rules::RuleEngine;

pub struct InspectionEngine {
    rules: RuleEngine,
    ai: Arc<dyn AiAnalyzer>,
    policy: RwLock<PolicyConfig>,
}

impl InspectionEngine {
    pub fn new(policy: PolicyConfig, ai_config: &AiConfig) -> Self {
        let analyzer: Arc<dyn AiAnalyzer> = Arc::from(build_analyzer(ai_config));
        Self::with_analyzer(policy, analyzer)
    }

    pub fn with_analyzer(policy: PolicyConfig, ai: Arc<dyn AiAnalyzer>) -> Self {
        Self {
            rules: RuleEngine::new(),
            ai,
            policy: RwLock::new(policy),
        }
    }

    pub fn analyzer_name(&self) -> &'static str {
        self.ai.name()
    }

    pub fn policy(&self) -> PolicyConfig {
        self.policy.read().map(|p| p.clone()).unwrap_or_default()
    }

    pub fn mode(&self) -> WafMode {
        self.policy().mode
    }

    pub fn update_policy(&self, next: PolicyConfig) -> Result<PolicyConfig, ConfigError> {
        if !(0.0..=1.0).contains(&next.block_threshold) {
            return Err(ConfigError::Validation(
                "block_threshold must be between 0.0 and 1.0".to_string(),
            ));
        }
        if next.rule_weight < 0.0 || next.ai_weight < 0.0 {
            return Err(ConfigError::Validation(
                "rule_weight and ai_weight must be non-negative".to_string(),
            ));
        }
        if next.rule_weight == 0.0 && next.ai_weight == 0.0 {
            return Err(ConfigError::Validation(
                "at least one of rule_weight or ai_weight must be positive".to_string(),
            ));
        }

        if let Ok(mut guard) = self.policy.write() {
            *guard = next.clone();
        }
        Ok(next)
    }

    pub async fn inspect(&self, req: &InspectionRequest) -> Verdict {
        let started = Instant::now();
        let policy = self.policy();

        let (rule_score, findings) = self.rules.evaluate(req);
        let ai_assessment = self.ai.analyze(req).await;
        let ai_score = ai_assessment.score.clamp(0.0, 1.0);

        let weight_sum = (policy.rule_weight + policy.ai_weight).max(f32::EPSILON);
        let weighted = (rule_score * policy.rule_weight + ai_score * policy.ai_weight) / weight_sum;

        // Hybrid fusion: allow either high-confidence signature hits or strong AI anomaly
        // scores to trigger enforcement independently while combining borderline signals.
        let combined_score = weighted
            .max(rule_score * 0.95)
            .max(ai_score * 0.90)
            .clamp(0.0, 1.0);

        let decision = if combined_score >= policy.block_threshold {
            match policy.mode {
                WafMode::Block => Decision::Block,
                WafMode::Monitor => Decision::MonitorFlag,
            }
        } else {
            Decision::Allow
        };

        Verdict {
            request_id: req.request_id.clone(),
            decision,
            combined_score,
            rule_score,
            ai_score,
            findings,
            ai_assessment,
            latency_us: started.elapsed().as_micros() as u64,
        }
    }
}
