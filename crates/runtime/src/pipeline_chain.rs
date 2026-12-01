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

/// Ordered list of pipeline stage names with path-based bypasses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StageChain {
    steps: Vec<String>,
    skip_paths: Vec<String>,
}

impl Default for StageChain {
    fn default() -> Self {
        Self {
            steps: CANONICAL_STAGES.iter().map(|s| (*s).to_owned()).collect(),
            skip_paths: Vec::new(),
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

    /// Reports whether `path` starts with a configured bypass prefix.
    pub fn should_skip(&self, path: &str) -> bool {
        self.skip_paths.iter().any(|prefix| path.starts_with(prefix))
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
