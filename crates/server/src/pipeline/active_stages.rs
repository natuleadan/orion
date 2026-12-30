//! Precomputed AOT bitmask of active optional stages on [`super::Pipeline`].

/// Compact bitmask capturing which optional pipeline stages are enabled.
///
/// Evaluated in a single bitwise check on the hot path instead of re-checking
/// dozens of `Option`/`Vec`/`bool` fields per request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ActiveStages(u32);

impl ActiveStages {
    /// Host or origin allowlist active.
    pub const EDGE_POLICY: u32 = 1 << 0;
    /// Skip-path or skip-rule filters active.
    pub const SKIP_RULES: u32 = 1 << 1;
    /// Response byte ceiling configured.
    pub const RESPONSE_CAP: u32 = 1 << 2;
    /// Uniform quota configured.
    pub const UNIFORM_QUOTA: u32 = 1 << 3;
    /// Pre-auth GCRA limiter configured.
    pub const PRE_GCRA: u32 = 1 << 4;
    /// Post-auth limiters (rate, token bucket, sliding window) configured.
    pub const POST_QUOTAS: u32 = 1 << 5;
    /// Auth hook configured.
    pub const AUTH: u32 = 1 << 6;
    /// Named guards, error recoverers, body checkers, or interceptors registered.
    pub const PARTICIPANTS: u32 = 1 << 7;
    /// Custom error renderer stack configured.
    pub const ERROR_RENDERERS: u32 = 1 << 8;
    /// Custom JSON codec configured.
    pub const JSON_CODEC: u32 = 1 << 9;
    /// Idempotency guard configured.
    pub const IDEMPOTENCY: u32 = 1 << 10;
    /// Breaker, bulkhead, shedder, bruteforce, retry, or timeout configured.
    pub const RESILIENCE: u32 = 1 << 11;
    /// Request/durable scope registry or strategy configured.
    pub const SCOPES: u32 = 1 << 12;
    /// Rate-key resolver configured.
    pub const RATE_KEY_RESOLVER: u32 = 1 << 13;
    /// Route table configured.
    pub const ROUTE_TABLE: u32 = 1 << 14;
    /// Feature flags or feature checker configured.
    pub const FEATURES: u32 = 1 << 15;
    /// Explicit stage chain or invalid chain state.
    pub const STAGE_CHAIN: u32 = 1 << 16;
    /// Stage hooks or call layers configured.
    pub const HOOKS_AND_LAYERS: u32 = 1 << 17;
    /// CSRF cookie mode or signing key configured.
    pub const CSRF_PROTECTION: u32 = 1 << 18;
    /// Dynamic `ETag` enabled.
    pub const DYNAMIC_ETAG: u32 = 1 << 19;
    /// Non-default failure policy (`FailOpen`).
    pub const FAIL_OPEN: u32 = 1 << 20;
    /// Levelled error-status chain configured.
    pub const ERROR_CHAIN: u32 = 1 << 21;
    /// Opt-in stage tracer configured.
    pub const STAGE_TRACER: u32 = 1 << 22;

    /// Creates an empty bitmask (all optional stages inactive).
    #[must_use]
    pub const fn empty() -> Self {
        Self(0)
    }

    /// Sets `flag` in the bitmask.
    pub const fn set(&mut self, flag: u32) {
        self.0 |= flag;
    }

    /// Returns `true` when `flag` is set.
    #[must_use]
    pub const fn contains(self, flag: u32) -> bool {
        (self.0 & flag) != 0
    }

    /// Returns `true` when no non-minimal stages are active (`bits == 0`).
    #[must_use]
    pub const fn is_minimal_compatible(self) -> bool {
        self.0 == 0
    }

    /// Returns the raw `u32` bitmask value.
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }
}

/// Sealed [`Pipeline`](super::Pipeline) whose [`ActiveStages`] bitmask was frozen at boot.
///
/// No `with_*` builder mutators exist on this type, preventing stale-bitmask bypasses.
/// Call [`Self::into_inner`] to unfreeze before mutating configuration.
#[derive(Debug)]
pub struct FrozenPipeline {
    inner: super::Pipeline,
    active_stages: ActiveStages,
}

impl FrozenPipeline {
    pub(super) const fn new(inner: super::Pipeline, active_stages: ActiveStages) -> Self {
        Self {
            inner,
            active_stages,
        }
    }

    /// Returns the frozen [`ActiveStages`] bitmask.
    #[must_use]
    pub const fn active_stages(&self) -> ActiveStages {
        self.active_stages
    }

    /// Unfreezes the pipeline so further builder configuration can be applied safely.
    #[must_use]
    pub fn into_inner(mut self) -> super::Pipeline {
        self.inner.frozen_stages = None;
        self.inner
    }

    /// Invokes the frozen pipeline for a single request.
    ///
    /// # Errors
    ///
    /// Propagates any [`orion_contracts::DomainError`] produced by the pipeline.
    pub async fn invoke(
        &mut self,
        req: super::PipelineRequest<'_>,
    ) -> Result<orion_contracts::OperationOutput, orion_contracts::DomainError> {
        self.inner.invoke(req).await
    }
}

impl std::ops::Deref for FrozenPipeline {
    type Target = super::Pipeline;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

#[cfg(test)]
mod tests {
    use super::ActiveStages;
    use crate::pipeline::Pipeline;

    #[test]
    fn bitmask_tracks_active_stages_and_minimal_compatibility() {
        let mut mask = ActiveStages::empty();
        assert!(mask.is_minimal_compatible());
        mask.set(ActiveStages::AUTH);
        mask.set(ActiveStages::DYNAMIC_ETAG);
        assert!(!mask.is_minimal_compatible());
        assert!(mask.contains(ActiveStages::AUTH));
        assert!(mask.contains(ActiveStages::DYNAMIC_ETAG));
        assert!(!mask.contains(ActiveStages::IDEMPOTENCY));

        let frozen = Pipeline::new().freeze();
        assert!(frozen.active_stages().is_minimal_compatible());
        let unfrozen = frozen.into_inner().with_dynamic_etag();
        let refrozen = unfrozen.freeze();
        assert!(refrozen.active_stages().contains(ActiveStages::DYNAMIC_ETAG));
        assert!(!refrozen.active_stages().is_minimal_compatible());
    }
}
