use std::net::IpAddr;
use std::sync::{Arc, RwLock};
use std::time::Instant;

pub use neurawaf_ai::AiIntelSnapshot;
use neurawaf_ai::{build_analyzer, AiAnalyzer};
use neurawaf_core::config::{AiConfig, ConfigError, PolicyConfig, WafMode};
use neurawaf_core::models::{AiAssessment, CustomRule, Decision, InspectionRequest, Verdict};
use neurawaf_rules::{RuleEngine, RuleError};

pub struct InspectionEngine {
    rules: RuleEngine,
    ai: Arc<dyn AiAnalyzer>,
    policy: RwLock<PolicyConfig>,
}

impl InspectionEngine {
    pub fn new(policy: PolicyConfig, ai_config: &AiConfig) -> Self {
        let analyzer: Arc<dyn AiAnalyzer> = Arc::from(build_analyzer(ai_config));
        Self {
            rules: RuleEngine::with_prompt_injection_guard(ai_config.prompt_injection_guard),
            ai: analyzer,
            policy: RwLock::new(policy),
        }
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

    pub fn ai_intel_snapshot(&self, limit: usize) -> AiIntelSnapshot {
        self.ai.intel_snapshot(limit)
    }

    pub fn reset_ip_behavior(&self, ip: IpAddr) -> bool {
        self.ai.reset_ip_behavior(ip)
    }

    pub fn builtin_rule_count(&self) -> usize {
        self.rules.builtin_rule_count()
    }

    pub fn list_custom_rules(&self) -> Vec<CustomRule> {
        self.rules.list_custom_rules()
    }

    pub fn load_custom_rules(&self, rules: Vec<CustomRule>) {
        self.rules.load_custom_rules(rules);
    }

    pub fn upsert_custom_rule(&self, rule: CustomRule) -> Result<CustomRule, RuleError> {
        self.rules.upsert_custom_rule(rule)
    }

    pub fn set_custom_rule_enabled(
        &self,
        id: &str,
        enabled: bool,
    ) -> Result<CustomRule, RuleError> {
        self.rules.set_custom_rule_enabled(id, enabled)
    }

    pub fn delete_custom_rule(&self, id: &str) -> bool {
        self.rules.delete_custom_rule(id)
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
        self.inspect_with_policy(req, None, true).await
    }

    /// Evaluates a request through rules and AI. Pass `record_feedback = false` for dry-run
    /// playground checks so simulated requests do not pollute live behavioral memory or baselines.
    pub async fn inspect_with_feedback(
        &self,
        req: &InspectionRequest,
        record_feedback: bool,
    ) -> Verdict {
        self.inspect_with_policy(req, None, record_feedback).await
    }

    /// Evaluates a request using an optional per-site [`PolicyConfig`] override.
    pub async fn inspect_with_policy(
        &self,
        req: &InspectionRequest,
        policy_override: Option<PolicyConfig>,
        record_feedback: bool,
    ) -> Verdict {
        let started = Instant::now();
        let policy = policy_override.unwrap_or_else(|| self.policy());

        let rule_eval = self.rules.evaluate(req);

        // Custom explicit Allow exception bypasses AI and enforcement immediately.
        if rule_eval.force_allow {
            return Verdict {
                request_id: req.request_id.clone(),
                decision: Decision::Allow,
                combined_score: 0.0,
                rule_score: 0.0,
                ai_score: 0.0,
                findings: Vec::new(),
                ai_assessment: AiAssessment {
                    analyzer: self.ai.name().to_string(),
                    score: 0.0,
                    category: None,
                    reasoning: "Bypassed inspection via custom Allow exception rule.".to_string(),
                    signals: vec!["custom_allow_exception".to_string()],
                },
                latency_us: started.elapsed().as_micros() as u64,
            };
        }

        let ai_assessment = self.ai.analyze_with_options(req, record_feedback).await;
        let ai_score = ai_assessment.score.clamp(0.0, 1.0);
        let rule_score = rule_eval.score;

        let weight_sum = (policy.rule_weight + policy.ai_weight).max(f32::EPSILON);
        let weighted = (rule_score * policy.rule_weight + ai_score * policy.ai_weight) / weight_sum;

        // Hybrid fusion: allow either high-confidence signature hits or strong AI anomaly
        // scores to trigger enforcement independently while combining borderline signals.
        let mut combined_score = weighted
            .max(rule_score * 0.95)
            .max(ai_score * 0.90)
            .clamp(0.0, 1.0);

        if rule_eval.force_block {
            combined_score = combined_score.max(1.0);
        }

        let decision = if rule_eval.force_block || combined_score >= policy.block_threshold {
            match policy.mode {
                WafMode::Block => Decision::Block,
                WafMode::Monitor => Decision::MonitorFlag,
            }
        } else {
            Decision::Allow
        };

        if record_feedback {
            self.ai.record_outcome(req, decision, combined_score);
        }

        Verdict {
            request_id: req.request_id.clone(),
            decision,
            combined_score,
            rule_score,
            ai_score,
            findings: rule_eval.findings,
            ai_assessment,
            latency_us: started.elapsed().as_micros() as u64,
        }
    }
}
