//! Error-pressure breaker over a sliding bucket window: sustained
//! failure share raises a drop probability, with periodic probes.

use crate::bucket_window::BucketWindow;
use crate::error::ResilienceError;

const BUCKETS: usize = 40;
const BUCKET_MS: u64 = 160;
const DEFAULT_SENSITIVITY: f64 = 1.25;
const MIN_SENSITIVITY: f64 = 1.08;
const STREAK_SLACK: f64 = 3.0;
const PROBE_INTERVAL_MS: u64 = 800;

#[derive(Debug, Default, Clone, Copy)]
struct PressureBucket {
    passed: u64,
    attempted: u64,
}

/// Probabilistic breaker driven by recent failure share.
#[derive(Debug, Clone)]
pub struct ErrorPressureBreaker {
    window: BucketWindow<PressureBucket>,
    sensitivity: f64,
    probe_interval_ms: u64,
    streak_slack: f64,
    last_pass_ms: u64,
    consecutive_failures: u64,
    rng_state: u64,
}

impl Default for ErrorPressureBreaker {
    fn default() -> Self {
        Self::new(DEFAULT_SENSITIVITY, 0x9E37_79B9_7F4A_7C15)
    }
}

impl ErrorPressureBreaker {
    /// Creates a breaker with pressure `sensitivity` (clamped to `>= 1.05`) and PRNG `seed`.
    #[must_use]
    pub fn new(sensitivity: f64, seed: u64) -> Self {
        Self {
            window: BucketWindow::new(BUCKETS, BUCKET_MS),
            sensitivity: sensitivity.max(MIN_SENSITIVITY),
            probe_interval_ms: PROBE_INTERVAL_MS,
            streak_slack: STREAK_SLACK,
            last_pass_ms: 0,
            consecutive_failures: 0,
            rng_state: if seed == 0 { 0xA5A5_5A5A_1234_5678 } else { seed },
        }
    }

    /// Sets the half-open probe interval in milliseconds.
    #[must_use]
    pub fn with_probe_interval_ms(mut self, probe_interval_ms: u64) -> Self { self.probe_interval_ms = probe_interval_ms; self }

    /// Sets the consecutive-failure slack before pressure accrues.
    #[must_use]
    pub fn with_streak_slack(mut self, streak_slack: f64) -> Self { self.streak_slack = streak_slack.max(0.0); self }

    /// Evaluates whether a request at `now_ms` should proceed or be shed.
    ///
    /// # Errors
    ///
    /// Returns [`ResilienceError::GateLatched`] when the pressure draw sheds the request.
    #[expect(clippy::cast_precision_loss, reason = "bucket and request counters fit the f64 mantissa")]
    #[expect(clippy::as_conversions, reason = "bounded counter conversions for pressure math")]
    pub fn allow(&mut self, now_ms: u64) -> Result<(), ResilienceError> {
        if self.last_pass_ms > 0 && now_ms.saturating_sub(self.last_pass_ms) > self.probe_interval_ms {
            self.last_pass_ms = now_ms;
            return Ok(());
        }
        let (passed, attempted, failing, working) = self.history(now_ms);
        let _ = (passed, attempted);
        let live = self.window.len() as f64;
        let failure_share = (failing as f64) / live;
        let streak = self.consecutive_failures as f64;
        let burden = ((streak - self.streak_slack).max(0.0)) / (streak + 8.0);
        let pressure = burden * (0.4 + failure_share) * self.sensitivity;
        let idle_relief = 1.0 - (working as f64 / live) * 0.5;
        let drop_probability = (pressure * idle_relief).clamp(0.0, 0.9);
        if drop_probability <= 0.0 {
            self.last_pass_ms = now_ms;
            return Ok(());
        }
        if self.next_unit_f64() < drop_probability {
            self.window.record_current(now_ms, |b| b.attempted += 1);
            self.consecutive_failures = self.consecutive_failures.saturating_add(1);
            return Err(ResilienceError::GateLatched);
        }
        self.last_pass_ms = now_ms;
        Ok(())
    }

    /// Records a successful call at `now_ms`.
    pub fn record_success(&mut self, now_ms: u64) {
        self.consecutive_failures = 0;
        self.window.record_current(now_ms, |b| {
            b.passed += 1;
            b.attempted += 1;
        });
    }

    /// Records a failed call at `now_ms`.
    pub fn record_failure(&mut self, now_ms: u64) {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        self.window.record_current(now_ms, |b| b.attempted += 1);
    }

    fn history(&mut self, now_ms: u64) -> (u64, u64, usize, usize) {
        let mut passed = 0_u64;
        let mut attempted = 0_u64;
        let mut failing = 0_usize;
        let mut working = 0_usize;
        self.window.fold_live(now_ms, |b| {
            passed += b.passed;
            attempted += b.attempted;
            if b.passed < b.attempted {
                failing += 1;
            } else if b.passed > 0 {
                working += 1;
            }
        });
        (passed, attempted, failing, working)
    }

    #[expect(clippy::cast_precision_loss, reason = "the 53-bit shifted value fits exactly in the f64 mantissa")]
    #[expect(clippy::as_conversions, reason = "fixed 2^53 scaling for the unit fraction")]
    fn next_unit_f64(&mut self) -> f64 {
        let mut x = self.rng_state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.rng_state = x;
        ((x >> 11) as f64) / ((1_u64 << 53) as f64)
    }
}

#[cfg(test)]
mod tests {
    use super::ErrorPressureBreaker;
    use crate::error::ResilienceError;

    #[test]
    fn pressure_breaker_throttles_on_sustained_failures_and_allows_periodic_probe() {
        let mut brk = ErrorPressureBreaker::default();
        for i in 0..40 {
            brk.record_failure(i * 10);
        }
        let mut rejected = 0_usize;
        for i in 40..80 {
            if matches!(brk.allow(400 + i), Err(ResilienceError::GateLatched)) {
                rejected += 1;
            }
        }
        assert!(rejected > 10, "expected probabilistic shedding, got {rejected}");
        assert!(brk.allow(2_000).is_ok(), "probe after the interval must succeed");
    }
}
