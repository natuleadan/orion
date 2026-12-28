//! Stateful zero-allocation executor for stage-chained [`BackoffPlan`] schedules.

use crate::backoff_schedule::{BackoffPlan, BackoffStage, BackoffStep, DelayCurve, JitterKind};
#[cfg(target_has_atomic = "64")]
use crate::retry_budget::RetryAllowance;

#[derive(Debug, Clone, Copy)]
struct StageCursor {
    stage_idx: u8,
    stage_steps: u32,
    started_at_ms: Option<u64>,
    last_call_ms: Option<u64>,
    prev_curve_ms: u64,
    prev_jitter_ms: u64,
}

impl StageCursor {
    const INITIAL: Self = Self {
        stage_idx: 0,
        stage_steps: 0,
        started_at_ms: None,
        last_call_ms: None,
        prev_curve_ms: 0,
        prev_jitter_ms: 0,
    };

    const fn advance_stage(&mut self) {
        self.stage_idx += 1;
        self.stage_steps = 0;
        self.started_at_ms = None;
        self.last_call_ms = None;
        self.prev_curve_ms = 0;
        self.prev_jitter_ms = 0;
    }

    const fn reset_current_stage(&mut self) {
        self.stage_steps = 0;
        self.started_at_ms = None;
        self.prev_curve_ms = 0;
        self.prev_jitter_ms = 0;
    }
}

/// Stateful zero-allocation executor for a [`BackoffPlan`].
#[derive(Debug, Clone, Copy)]
pub struct BackoffRunner {
    plan: BackoffPlan,
    cursor: StageCursor,
    total_attempts: u32,
}

impl BackoffRunner {
    pub(crate) const fn new(plan: &BackoffPlan) -> Self {
        Self {
            plan: *plan,
            cursor: StageCursor::INITIAL,
            total_attempts: 0,
        }
    }

    /// Advances the active stage at monotonic `now_ms` using deterministic `entropy` for jitter.
    #[must_use]
    pub fn step(&mut self, now_ms: u64, entropy: u64) -> BackoffStep {
        let mixed = splitmix64(
            entropy ^ u64::from(self.total_attempts).wrapping_mul(0x9E37_79B9_7F4A_7C15),
        );
        while self.cursor.stage_idx < self.plan.len {
            let stage = self.plan.stages[usize::from(self.cursor.stage_idx)];
            if let Some(delay_ms) = self.eval_stage(stage, now_ms, mixed) {
                self.total_attempts = self.total_attempts.saturating_add(1);
                return BackoffStep::Wait {
                    delay_ms,
                    next_at_ms: now_ms.saturating_add(delay_ms),
                    attempt: self.total_attempts,
                };
            }
            self.cursor.advance_stage();
        }
        BackoffStep::Exhausted
    }

    /// Advances the plan and deducts `cost` credits from `allowance` only when yielding `Wait`.
    #[cfg(target_has_atomic = "64")]
    #[must_use]
    pub fn step_with_allowance(
        &mut self,
        now_ms: u64,
        entropy: u64,
        allowance: &RetryAllowance,
        cost: u64,
    ) -> BackoffStep {
        let next = self.step(now_ms, entropy);
        match next {
            BackoffStep::Wait { .. } if allowance.consume(cost) => next,
            _ => BackoffStep::Exhausted,
        }
    }

    /// Resets all stage and attempt counters back to initial state.
    pub const fn reset(&mut self) {
        self.cursor = StageCursor::INITIAL;
        self.total_attempts = 0;
    }

    fn eval_stage(&mut self, stage: BackoffStage, now_ms: u64, entropy: u64) -> Option<u64> {
        if let (Some(idle_ms), Some(last_ms)) = (stage.idle_reset_ms, self.cursor.last_call_ms)
            && now_ms.saturating_sub(last_ms) >= idle_ms
        {
            self.cursor.reset_current_stage();
        }
        self.cursor.last_call_ms = Some(now_ms);

        if let Some(limit) = stage.max_retries
            && self.cursor.stage_steps >= limit
        {
            return None;
        }
        if let Some(deadline_ms) = stage.deadline_ms {
            let started = *self.cursor.started_at_ms.get_or_insert(now_ms);
            if now_ms.saturating_sub(started) >= deadline_ms {
                return None;
            }
        }

        let raw = match stage.curve {
            DelayCurve::Stop => return None,
            DelayCurve::Constant { ms } => ms,
            DelayCurve::StepLinear { step_ms } => {
                step_ms.saturating_mul(u64::from(self.cursor.stage_steps.saturating_add(1)))
            }
            DelayCurve::Geometric {
                initial_ms,
                factor_num,
                factor_den,
            } => {
                if self.cursor.stage_steps == 0 {
                    initial_ms
                } else {
                    let scaled = u128::from(self.cursor.prev_curve_ms)
                        .saturating_mul(u128::from(factor_num))
                        / u128::from(factor_den);
                    u64::try_from(scaled).unwrap_or(u64::MAX)
                }
            }
            DelayCurve::FibScaled { unit_ms } => {
                unit_ms.saturating_mul(fibonacci_n(self.cursor.stage_steps))
            }
        };
        self.cursor.prev_curve_ms = raw;
        self.cursor.stage_steps = self.cursor.stage_steps.saturating_add(1);

        let mut bounded = raw;
        if let Some(ceil) = stage.ceiling_ms {
            bounded = bounded.min(ceil);
        }
        if let Some(floor) = stage.floor_ms {
            bounded = bounded.max(floor);
        }
        let final_delay = match stage.jitter {
            Some(kind) => {
                let j = apply_jitter(bounded, self.cursor.prev_jitter_ms, kind, entropy);
                self.cursor.prev_jitter_ms = j;
                j
            }
            None => bounded,
        };
        Some(final_delay)
    }
}

fn fibonacci_n(step: u32) -> u64 {
    let mut a = 1_u64;
    let mut b = 1_u64;
    for _ in 0..step {
        let next = a.saturating_add(b);
        a = b;
        b = next;
    }
    a
}

fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = x;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn uniform_inclusive(lo: u64, hi: u64, entropy: u64) -> u64 {
    if hi <= lo {
        return lo;
    }
    let span = hi - lo;
    if span == u64::MAX {
        return entropy;
    }
    lo + (entropy % (span + 1))
}

fn apply_jitter(delay_ms: u64, prev_ms: u64, kind: JitterKind, entropy: u64) -> u64 {
    match kind {
        JitterKind::Full => uniform_inclusive(0, delay_ms, entropy),
        JitterKind::Equal => {
            let half = delay_ms / 2;
            uniform_inclusive(half, delay_ms, entropy)
        }
        JitterKind::Decorrelated { base_ms } => {
            let ceiling = prev_ms.max(base_ms).saturating_mul(3).min(delay_ms.max(base_ms));
            uniform_inclusive(base_ms, ceiling, entropy)
        }
        JitterKind::RangeBps { min_bps, max_bps } => {
            let lo = u64::try_from(u128::from(delay_ms).saturating_mul(u128::from(min_bps)) / 10_000)
                .unwrap_or(u64::MAX);
            let hi = u64::try_from(u128::from(delay_ms).saturating_mul(u128::from(max_bps)) / 10_000)
                .unwrap_or(u64::MAX);
            uniform_inclusive(lo, hi, entropy)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::backoff_schedule::{BackoffPlan, BackoffStage, BackoffStep, JitterKind};

    #[test]
    fn stage_chaining_fib_and_constant() {
        let plan = BackoffPlan::from_stage(BackoffStage::fib_scaled(10).with_max_retries(3))
            .chain(BackoffStage::constant(500).with_max_retries(1))
            .expect("chain");
        let mut runner = plan.runner();
        let delays: alloc::vec::Vec<u64> = (0..4)
            .map(|i| match runner.step(i * 100, 7) {
                BackoffStep::Wait { delay_ms, .. } => delay_ms,
                BackoffStep::Exhausted => panic!("unexpected exhausted at {i}"),
            })
            .collect();
        assert_eq!(delays, alloc::vec![10, 10, 20, 500]);
        assert_eq!(runner.step(1000, 7), BackoffStep::Exhausted);
    }

    #[test]
    fn geometric_ceiling_idle_reset_and_jitter() {
        let stage = BackoffStage::geometric(50)
            .with_ceiling_ms(120)
            .with_idle_reset_ms(1_000)
            .with_jitter(JitterKind::Equal)
            .expect("jitter");
        let mut runner = stage.into_plan().runner();
        let BackoffStep::Wait { delay_ms: d1, .. } = runner.step(0, 11) else {
            panic!("wait 1");
        };
        assert!((25..=50).contains(&d1));
        let BackoffStep::Wait { delay_ms: d2, .. } = runner.step(100, 22) else {
            panic!("wait 2");
        };
        assert!((50..=100).contains(&d2));
        let BackoffStep::Wait { delay_ms: d3, .. } = runner.step(2_000, 33) else {
            panic!("wait 3 after idle reset");
        };
        assert!((25..=50).contains(&d3));
    }

    #[cfg(target_has_atomic = "64")]
    #[test]
    fn allowance_gated_runner_exhausts_when_credits_deplete() {
        let allowance = crate::retry_budget::RetryAllowance::seeded(5, 1, 1);
        let mut runner = BackoffStage::constant(10)
            .with_max_retries(5)
            .into_plan()
            .runner();
        assert!(matches!(
            runner.step_with_allowance(0, 1, &allowance, 1),
            BackoffStep::Wait { delay_ms: 10, .. }
        ));
        assert_eq!(
            runner.step_with_allowance(20, 1, &allowance, 1),
            BackoffStep::Exhausted
        );
    }
}
