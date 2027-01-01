use std::sync::Arc;
use std::time::Instant;

use neurawaf_ai::{build_analyzer, AiAnalyzer};
use neurawaf_core::config::{AiConfig, PolicyConfig, WafMode};
use neurawaf_core::models::{Decision, InspectionRequest, Verdict};
use neurawaf_rules::RuleEngine;

pub struct InspectionEngine {
    rules: RuleEngine,
    ai: Arc<dyn AiAnalyzer>,
    policy: PolicyConfig,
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
            policy,
        }
    }

    pub fn analyzer_name(&self) -> &'static str {
        self.ai.name()
    }

    pub fn mode(&self) -> WafMode {
        self.policy.mode
    }

    pub async fn inspect(&self, req: &InspectionRequest) -> Verdict {
        let started = Instant::now();

        let (rule_score, findings) = self.rules.evaluate(req);
        let ai_assessment = self.ai.analyze(req).await;
        let ai_score = ai_assessment.score.clamp(0.0, 1.0);

        let weight_sum = (self.policy.rule_weight + self.policy.ai_weight).max(f32::EPSILON);
        let weighted =
            (rule_score * self.policy.rule_weight + ai_score * self.policy.ai_weight) / weight_sum;

        // Hybrid fusion: allow either high-confidence signature hits or strong AI anomaly
        // scores to trigger enforcement independently while combining borderline signals.
        let combined_score = weighted
            .max(rule_score * 0.95)
            .max(ai_score * 0.90)
            .clamp(0.0, 1.0);

        let decision = if combined_score >= self.policy.block_threshold {
            match self.policy.mode {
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
