//! Stage-chained zero-allocation backoff schedules (`no_std`).

pub use crate::backoff_runner::BackoffRunner;

/// Maximum number of sequential stages in a single inline [`BackoffPlan`].
pub const MAX_BACKOFF_STAGES: usize = 4;

/// Error constructing a [`BackoffPlan`] or [`BackoffStage`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PlanError {
    /// Appending a stage would exceed [`MAX_BACKOFF_STAGES`].
    StageLimitExceeded,
    /// Invalid schedule parameter (e.g. zero ratio component or inverted jitter range).
    InvalidParameter,
}

impl core::fmt::Display for PlanError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::StageLimitExceeded => f.write_str("backoff plan exceeds maximum stage count"),
            Self::InvalidParameter => f.write_str("invalid backoff schedule parameter"),
        }
    }
}

impl core::error::Error for PlanError {}

/// Deterministic jitter distribution applied to a stage delay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum JitterKind {
    /// Uniform in `[0, delay]`.
    Full,
    /// Uniform in `[delay / 2, delay]`.
    Equal,
    /// AWS-style decorrelated jitter: uniform in `[base_ms, prev * 3]`.
    Decorrelated {
        /// Floor delay in milliseconds.
        base_ms: u64,
    },
    /// Uniform within `[min_bps, max_bps]` basis points of `delay` (`10_000 = 100%`).
    RangeBps {
        /// Lower bound in basis points.
        min_bps: u32,
        /// Upper bound in basis points.
        max_bps: u32,
    },
}

/// Single step produced by [`BackoffRunner::step`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BackoffStep {
    /// Wait `delay_ms` until `next_at_ms` before executing retry `attempt` (1-indexed).
    Wait {
        /// Delay in milliseconds.
        delay_ms: u64,
        /// Monotonic timestamp `now_ms.saturating_add(delay_ms)`.
        next_at_ms: u64,
        /// 1-indexed attempt counter.
        attempt: u32,
    },
    /// Schedule (or retry allowance) is exhausted; stop retrying.
    Exhausted,
}

/// Base delay progression curve for a [`BackoffStage`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DelayCurve {
    /// Emits no retries.
    Stop,
    /// Constant delay in milliseconds.
    Constant {
        /// Fixed interval in milliseconds.
        ms: u64,
    },
    /// Linear progression `step_ms * attempt`.
    StepLinear {
        /// Increment per attempt in milliseconds.
        step_ms: u64,
    },
    /// Geometric progression `initial_ms * (factor_num / factor_den)^(attempt - 1)`.
    Geometric {
        /// First-attempt delay in milliseconds.
        initial_ms: u64,
        /// Growth numerator (`> 0`).
        factor_num: u64,
        /// Growth denominator (`> 0`).
        factor_den: u64,
    },
    /// Fibonacci multiples of `unit_ms` (`1, 1, 2, 3, 5, ...`).
    FibScaled {
        /// Base unit in milliseconds.
        unit_ms: u64,
    },
}

/// One self-contained retry stage with curve, bounds, idle reset, and optional jitter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackoffStage {
    pub(crate) curve: DelayCurve,
    pub(crate) max_retries: Option<u32>,
    pub(crate) floor_ms: Option<u64>,
    pub(crate) ceiling_ms: Option<u64>,
    pub(crate) deadline_ms: Option<u64>,
    pub(crate) idle_reset_ms: Option<u64>,
    pub(crate) jitter: Option<JitterKind>,
}

impl BackoffStage {
    const fn from_curve(curve: DelayCurve) -> Self {
        Self {
            curve,
            max_retries: None,
            floor_ms: None,
            ceiling_ms: None,
            deadline_ms: None,
            idle_reset_ms: None,
            jitter: None,
        }
    }

    /// Stage that immediately stops retrying.
    #[must_use]
    pub const fn stop() -> Self {
        Self::from_curve(DelayCurve::Stop)
    }

    /// Constant delay stage (`ms` milliseconds per attempt).
    #[must_use]
    pub const fn constant(ms: u64) -> Self {
        Self::from_curve(DelayCurve::Constant { ms })
    }

    /// Linear delay stage (`step_ms * attempt`).
    #[must_use]
    pub const fn step_linear(step_ms: u64) -> Self {
        Self::from_curve(DelayCurve::StepLinear { step_ms })
    }

    /// Binary geometric stage (`initial_ms * 2^(attempt - 1)`).
    #[must_use]
    pub const fn geometric(initial_ms: u64) -> Self {
        Self::from_curve(DelayCurve::Geometric {
            initial_ms,
            factor_num: 2,
            factor_den: 1,
        })
    }

    /// Custom rational geometric stage `initial_ms * (factor_num / factor_den)^(attempt - 1)`.
    ///
    /// # Errors
    ///
    /// Returns [`PlanError::InvalidParameter`] if `factor_num == 0` or `factor_den == 0`.
    pub const fn geometric_ratio(
        initial_ms: u64,
        factor_num: u64,
        factor_den: u64,
    ) -> Result<Self, PlanError> {
        if factor_num == 0 || factor_den == 0 {
            return Err(PlanError::InvalidParameter);
        }
        Ok(Self::from_curve(DelayCurve::Geometric {
            initial_ms,
            factor_num,
            factor_den,
        }))
    }

    /// Fibonacci-scaled stage (`unit_ms * fib(attempt)`).
    #[must_use]
    pub const fn fib_scaled(unit_ms: u64) -> Self {
        Self::from_curve(DelayCurve::FibScaled { unit_ms })
    }

    /// Caps retries emitted by this stage at `limit`.
    #[must_use]
    pub const fn with_max_retries(mut self, limit: u32) -> Self {
        self.max_retries = Some(limit);
        self
    }

    /// Enforces a minimum emitted delay of `floor_ms`.
    #[must_use]
    pub const fn with_floor_ms(mut self, floor_ms: u64) -> Self {
        self.floor_ms = Some(floor_ms);
        self
    }

    /// Enforces a maximum emitted delay of `ceiling_ms`.
    #[must_use]
    pub const fn with_ceiling_ms(mut self, ceiling_ms: u64) -> Self {
        self.ceiling_ms = Some(ceiling_ms);
        self
    }

    /// Exhausts this stage once elapsed time since its first call reaches `deadline_ms`.
    #[must_use]
    pub const fn with_deadline_ms(mut self, deadline_ms: u64) -> Self {
        self.deadline_ms = Some(deadline_ms);
        self
    }

    /// Resets this stage's progression when idle gap between steps reaches `idle_reset_ms`.
    #[must_use]
    pub const fn with_idle_reset_ms(mut self, idle_reset_ms: u64) -> Self {
        self.idle_reset_ms = Some(idle_reset_ms);
        self
    }

    /// Attaches deterministic jitter to delays emitted by this stage.
    ///
    /// # Errors
    ///
    /// Returns [`PlanError::InvalidParameter`] when `RangeBps` has `min_bps > max_bps`.
    pub const fn with_jitter(mut self, kind: JitterKind) -> Result<Self, PlanError> {
        if let JitterKind::RangeBps { min_bps, max_bps } = kind
            && min_bps > max_bps
        {
            return Err(PlanError::InvalidParameter);
        }
        self.jitter = Some(kind);
        Ok(self)
    }

    /// Wraps this single stage into a [`BackoffPlan`].
    #[must_use]
    pub const fn into_plan(self) -> BackoffPlan {
        BackoffPlan::from_stage(self)
    }
}

/// Ordered sequence of up to [`MAX_BACKOFF_STAGES`] retry stages (zero heap allocations).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackoffPlan {
    pub(crate) stages: [BackoffStage; MAX_BACKOFF_STAGES],
    pub(crate) len: u8,
}

impl BackoffPlan {
    /// Creates a single-stage plan.
    #[must_use]
    pub const fn from_stage(stage: BackoffStage) -> Self {
        let mut stages = [BackoffStage::stop(); MAX_BACKOFF_STAGES];
        stages[0] = stage;
        Self { stages, len: 1 }
    }

    /// Appends `next` to run once all prior stages are exhausted.
    ///
    /// # Errors
    ///
    /// Returns [`PlanError::StageLimitExceeded`] when the plan already holds [`MAX_BACKOFF_STAGES`].
    pub fn chain(mut self, next: BackoffStage) -> Result<Self, PlanError> {
        let idx = usize::from(self.len);
        if idx >= MAX_BACKOFF_STAGES {
            return Err(PlanError::StageLimitExceeded);
        }
        self.stages[idx] = next;
        self.len += 1;
        Ok(self)
    }

    /// Returns the number of configured stages.
    #[must_use]
    pub fn stage_count(&self) -> usize {
        usize::from(self.len)
    }

    /// Creates a stateful [`BackoffRunner`] starting at stage `0`.
    #[must_use]
    pub const fn runner(&self) -> BackoffRunner {
        BackoffRunner::new(self)
    }
}
