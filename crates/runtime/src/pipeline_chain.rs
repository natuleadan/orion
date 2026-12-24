//! Declarative, mutable stage chains with explicit composition operators.

use crate::error::RuntimeError;

/// Canonical stage order for an unmodified chain.
pub const CANONICAL_STAGES: [&str; 7] = [
    "ingress",
    "security",
    "auth",
    "guard",
    "resilience",
    "handler",
    "egress",
];

/// Typed short-circuit decision returned by a guard or interceptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChainDecision {
    /// Continue to the next stage.
    Continue,
    /// Emit an early response with the given HTTP status.
    ShortCircuit(u16),
}

impl ChainDecision {
    /// Reports whether the chain should keep running.
    pub const fn continues(self) -> bool {
        matches!(self, Self::Continue)
    }

    /// Creates a short-circuit decision with a valid HTTP response status.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::InvalidPipelineStatus`] outside `100..=599`.
    pub fn try_short_circuit(status: u16) -> Result<Self, RuntimeError> {
        if (100..=599).contains(&status) {
            Ok(Self::ShortCircuit(status))
        } else {
            Err(RuntimeError::InvalidPipelineStatus)
        }
    }
}

/// One pipeline protection a [`SkipRule`] can bypass for a path prefix.
///
/// `Csrf` is decomposed from authentication: skipping `Authn` alone does
/// not skip the CSRF check. `Mfa` and route auth-mode enforcement stay
/// coupled to `Authn` (they need an authenticated identity to run).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SkipStage {
    /// Identity resolution (auth hook / issuers, brute-force gate).
    Authn,
    /// CSRF double-submit / signed-token verification.
    Csrf,
    /// Authorization guards (global and named).
    Guard,
    /// Quota rails (pre-auth consumption and post-auth buckets).
    Quota,
    /// MFA step-up verification after authentication.
    Mfa,
}

/// Path-prefix bypass for an explicit set of [`SkipStage`] protections.
///
/// Matching is segment-boundary aware on canonical paths: prefix
/// `/public` covers `/public` and `/public/health` but not `/publicity`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkipRule {
    prefix: String,
    stages: Vec<SkipStage>,
}

impl SkipRule {
    /// Creates a rule for `prefix` bypassing `stages`. The prefix is
    /// normalized by stripping trailing slashes (except the root).
    #[must_use]
    pub fn new(prefix: impl Into<String>, stages: impl IntoIterator<Item = SkipStage>) -> Self {
        let raw = prefix.into();
        let trimmed = raw.trim_end_matches('/');
        let prefix = if trimmed.is_empty() { String::from("/") } else { String::from(trimmed) };
        Self {
            prefix,
            stages: stages.into_iter().collect(),
        }
    }

    /// Returns the normalized bypass prefix.
    #[must_use]
    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    /// Returns the bypassed stages for this rule.
    #[must_use]
    pub fn stages(&self) -> &[SkipStage] {
        &self.stages
    }

    /// Reports whether `stage` is bypassed by this rule.
    #[must_use]
    pub fn skips(&self, stage: SkipStage) -> bool {
        self.stages.contains(&stage)
    }
}

/// Segment-boundary prefix match used by every skip surface.
#[must_use]
pub fn skip_prefix_matches(prefix: &str, path: &str) -> bool {
    if prefix == "/" {
        return true;
    }
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Ordered list of pipeline stage names with path-based bypasses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StageChain {
    steps: Vec<String>,
    skip_paths: Vec<String>,
    skip_rules: Vec<SkipRule>,
}

impl Default for StageChain {
    fn default() -> Self {
        Self {
            steps: CANONICAL_STAGES.iter().map(|s| (*s).to_owned()).collect(),
            skip_paths: Vec::new(),
            skip_rules: Vec::new(),
        }
    }
}

impl StageChain {
    /// Creates the canonical seven-stage chain.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the ordered stage names.
    pub fn names(&self) -> Vec<&str> {
        self.steps.iter().map(String::as_str).collect()
    }

    /// Returns the stage count.
    pub fn len(&self) -> usize {
        self.steps.len()
    }

    /// Returns whether the chain is empty.
    pub fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }

    /// Returns whether `stage` is present.
    pub fn contains(&self, stage: &str) -> bool {
        self.steps.iter().any(|s| s == stage)
    }

    fn position(&self, stage: &str) -> Result<usize, RuntimeError> {
        self.steps
            .iter()
            .position(|s| s == stage)
            .ok_or(RuntimeError::InvalidStage)
    }

    /// Inserts `step` immediately before `target`.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::InvalidStage`] when `target` is absent or duplicated.
    pub fn insert_before(&mut self, target: &str, step: impl Into<String>) -> Result<(), RuntimeError> {
        let at = self.position(target)?;
        let name = step.into();
        if self.contains(&name) || name.is_empty() {
            return Err(RuntimeError::InvalidStage);
        }
        self.steps.insert(at, name);
        Ok(())
    }

    /// Inserts `step` immediately after `target`.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::InvalidStage`] when `target` is absent or duplicated.
    pub fn insert_after(&mut self, target: &str, step: impl Into<String>) -> Result<(), RuntimeError> {
        let at = self.position(target)?;
        let name = step.into();
        if self.contains(&name) || name.is_empty() {
            return Err(RuntimeError::InvalidStage);
        }
        self.steps.insert(at + 1, name);
        Ok(())
    }

    /// Replaces `target` with `step`, preserving its position.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::InvalidStage`] when `target` is absent.
    pub fn replace(&mut self, target: &str, step: impl Into<String>) -> Result<(), RuntimeError> {
        let at = self.position(target)?;
        let name = step.into();
        if name.is_empty() || (self.contains(&name) && name != target) {
            return Err(RuntimeError::InvalidStage);
        }
        self.steps[at] = name;
        Ok(())
    }

    /// Removes `target` from the chain.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::InvalidStage`] when `target` is absent.
    pub fn without(&mut self, target: &str) -> Result<(), RuntimeError> {
        let at = self.position(target)?;
        self.steps.remove(at);
        Ok(())
    }

    /// Adds path prefixes that bypass guarded stages.
    #[must_use]
    pub fn with_skip_paths(mut self, paths: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.skip_paths.extend(
            paths
                .into_iter()
                .map(Into::into)
                .filter(|prefix: &String| prefix.starts_with('/')),
        );
        self
    }

    /// Returns the configured bypass prefixes.
    pub fn skip_paths(&self) -> &[String] {
        &self.skip_paths
    }

    /// Reports whether `path` falls under a configured bypass prefix
    /// (segment-boundary match, untyped full-bypass semantics).
    pub fn should_skip(&self, path: &str) -> bool {
        self.skip_paths
            .iter()
            .any(|prefix| skip_prefix_matches(prefix, path))
            || self.skip_rules.iter().any(|rule| skip_prefix_matches(rule.prefix(), path))
    }

    /// Adds one typed bypass rule (invalid prefixes are ignored, like
    /// [`StageChain::with_skip_paths`]).
    #[must_use]
    pub fn with_skip_rule(mut self, rule: SkipRule) -> Self {
        if rule.prefix().starts_with('/') {
            self.skip_rules.push(rule);
        }
        self
    }

    /// Returns the configured typed bypass rules.
    pub fn skip_rules(&self) -> &[SkipRule] {
        &self.skip_rules
    }

    /// Union of stages bypassed for `path` by typed rules and by untyped
    /// [`StageChain::with_skip_paths`] prefixes (untyped = every stage).
    #[must_use]
    pub fn skip_stages_for(&self, path: &str) -> Vec<SkipStage> {
        let mut stages: Vec<SkipStage> = Vec::new();
        let mut push = |stage: SkipStage| {
            if !stages.contains(&stage) {
                stages.push(stage);
            }
        };
        if self
            .skip_paths
            .iter()
            .any(|prefix| skip_prefix_matches(prefix, path))
        {
            for stage in [
                SkipStage::Authn,
                SkipStage::Csrf,
                SkipStage::Guard,
                SkipStage::Quota,
                SkipStage::Mfa,
            ] {
                push(stage);
            }
        }
        for rule in &self.skip_rules {
            if skip_prefix_matches(rule.prefix(), path) {
                for stage in &rule.stages {
                    push(*stage);
                }
            }
        }
        stages
    }

    /// Verifies that no stage appears twice and that the canonical relative order holds.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::InvalidStage`] when the chain is inconsistent.
    pub fn validate(&self) -> Result<(), RuntimeError> {
        let mut seen = std::collections::BTreeSet::new();
        for step in &self.steps {
            if !seen.insert(step.as_str()) {
                return Err(RuntimeError::InvalidStage);
            }
        }
        let mut last = 0_usize;
        for canonical in CANONICAL_STAGES {
            if let Some(at) = self.steps.iter().position(|s| s == canonical)
                && at < last
            {
                return Err(RuntimeError::InvalidStage);
            }
            if let Some(at) = self.steps.iter().position(|s| s == canonical) {
                last = at;
            }
        }
        if self
            .skip_paths
            .iter()
            .any(|prefix| !prefix.starts_with('/'))
            || self
                .skip_rules
                .iter()
                .any(|rule| !rule.prefix().starts_with('/'))
        {
            return Err(RuntimeError::InvalidStage);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use orion_contracts::test_util::SplitMix64;

    #[test]
    fn canonical_chain_has_seven_ordered_stages() {
        let chain = StageChain::new();
        assert_eq!(chain.names(), CANONICAL_STAGES);
        assert_eq!(chain.len(), 7);
        assert!(chain.validate().is_ok());
    }

    #[test]
    fn composition_operators_preserve_position() {
        let mut chain = StageChain::new();
        chain
            .insert_before("guard", "pre-guard")
            .expect("insert before");
        chain.insert_after("guard", "post-guard").expect("insert after");
        let names = chain.names();
        let guard = names.iter().position(|n| *n == "guard").expect("guard");
        assert_eq!(names[guard - 1], "pre-guard");
        assert_eq!(names[guard + 1], "post-guard");

        chain.replace("guard", "renamed-guard").expect("replace");
        assert!(chain.contains("renamed-guard"));
        assert!(!chain.contains("guard"));
        chain.without("post-guard").expect("without");
        assert!(!chain.contains("post-guard"));
        assert!(chain.validate().is_ok());
    }

    #[test]
    fn unknown_targets_are_rejected() {
        let mut chain = StageChain::new();
        assert!(chain.insert_before("missing", "x").is_err());
        assert!(chain.insert_after("missing", "x").is_err());
        assert!(chain.replace("missing", "x").is_err());
        assert!(chain.without("missing").is_err());
        assert!(chain.insert_after("auth", "ingress").is_err());
    }

    #[test]
    fn skip_paths_match_prefixes() {
        let chain = StageChain::new().with_skip_paths(["/public", "/health"]);
        assert!(chain.should_skip("/public/health"));
        assert!(chain.should_skip("/health"));
        assert!(!chain.should_skip("/orders"));
    }

    #[test]
    fn skip_matching_respects_segment_boundaries() {
        let chain = StageChain::new().with_skip_paths(["/public"]);
        assert!(chain.should_skip("/public"));
        assert!(chain.should_skip("/public/health"));
        assert!(!chain.should_skip("/publicity"), "sibling prefix must not inherit the bypass");
        let root = StageChain::new().with_skip_paths(["/"]);
        assert!(root.should_skip("/anything"), "root prefix covers every path");
        let typed = StageChain::new().with_skip_rule(SkipRule::new("/api/", [SkipStage::Authn]));
        assert_eq!(typed.skip_rules()[0].prefix(), "/api", "trailing slash normalized");
        assert_eq!(typed.skip_stages_for("/api/users"), vec![SkipStage::Authn]);
        assert_eq!(typed.skip_stages_for("/apis"), Vec::new());
        let legacy = StageChain::new().with_skip_paths(["/public"]);
        assert_eq!(legacy.skip_stages_for("/public/x").len(), 5, "legacy paths bypass every stage");
    }

    #[test]
    fn short_circuit_decision_is_typed() {
        assert!(ChainDecision::Continue.continues());
        assert!(!ChainDecision::ShortCircuit(403).continues());
    }

    #[test]
    fn property_random_chain_mutations_keep_invariants() {
        let operations = ["before", "after", "replace", "without"];
        for seed in 0..32_u64 {
            let mut rng = SplitMix64::new(seed);
            let mut chain = StageChain::new();
            for _ in 0..24 {
                let target = CANONICAL_STAGES[(usize::try_from(rng.next_u64()).unwrap_or(0)) % CANONICAL_STAGES.len()];
                let op = operations[(usize::try_from(rng.next_u64()).unwrap_or(0)) % operations.len()];
                let custom = format!("custom-{}", rng.next_u64() % 8);
                match op {
                    "before" => {
                        let _ = chain.insert_before(target, custom);
                    }
                    "after" => {
                        let _ = chain.insert_after(target, custom);
                    }
                    "replace" => {
                        let _ = chain.replace(target, custom);
                    }
                    _ => {
                        let _ = chain.without(target);
                    }
                }
                assert!(chain.validate().is_ok(), "seed {seed} produced invalid chain");
                assert!(
                    chain.len() <= CANONICAL_STAGES.len() + 8,
                    "seed {seed} grew unbounded"
                );
            }
        }
    }
}
