//! CPU-aware in-flight pressure shedder over a sliding bucket window.

use crate::bucket_window::BucketWindow;

const BUCKETS: usize = 40;
const BUCKET_MS: u64 = 100;
const DEFAULT_CPU_MILLI: u32 = 800;
const SMOOTHING: f64 = 0.3;

#[derive(Debug, Default, Clone, Copy)]
struct ShedBucket {
    completed: u64,
    latency_sum_ms: u64,
}

/// Admission outcome returned by [`PressureShedder::allow`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ShedDecision {
    /// Request admitted; completion is reported later via `record_pass` or `record_fail`.
    Allow,
    /// Node is saturated; caller should reject immediately with HTTP `503`.
    Shed,
}

/// Sheds new work when CPU pressure coincides with in-flight counts
/// above the capacity estimated from recent throughput and latency.
#[derive(Debug, Clone)]
pub struct PressureShedder {
    cpu_threshold_milli: u32,
    smoothing: f64,
    window: BucketWindow<ShedBucket>,
    inflight: u64,
    smoothed_inflight: f64,
}

impl Default for PressureShedder {
    fn default() -> Self {
        Self::new(DEFAULT_CPU_MILLI)
    }
}

impl PressureShedder {
    /// Creates a shedder with CPU threshold `cpu_threshold_milli` (`850` = `85%`).
    #[must_use]
    pub fn new(cpu_threshold_milli: u32) -> Self {
        Self {
            cpu_threshold_milli: cpu_threshold_milli.clamp(100, 1_000),
            smoothing: SMOOTHING,
            window: BucketWindow::new(BUCKETS, BUCKET_MS),
            inflight: 0,
            smoothed_inflight: 0.0,
        }
    }

    /// Sets the in-flight smoothing factor (clamped to `0.001..=1.0`).
    #[must_use]
    pub fn with_smoothing(mut self, smoothing: f64) -> Self {
        self.smoothing = smoothing.clamp(0.001, 1.0);
        self
    }

    /// Evaluates admission at `now_ms` given current `cpu_milli` (`0..=1000`).
    pub fn allow(&mut self, now_ms: u64, cpu_milli: u32) -> ShedDecision {
        self.allow_with_threshold(now_ms, cpu_milli, self.cpu_threshold_milli)
    }

    /// Evaluates admission against an explicit `threshold_milli` instead of the
    /// configured one. Capacity accounting (in-flight, window, smoothed count)
    /// stays shared.
    pub fn allow_with_threshold(&mut self, now_ms: u64, cpu_milli: u32, threshold_milli: u32) -> ShedDecision {
        if self.saturated(now_ms, cpu_milli, threshold_milli) {
            return ShedDecision::Shed;
        }
        self.inflight = self.inflight.saturating_add(1);
        ShedDecision::Allow
    }

    /// Records a completed request with latency `rt_ms` at `now_ms`.
    pub fn record_pass(&mut self, now_ms: u64, rt_ms: u64) {
        self.settle_inflight();
        self.window.record_current(now_ms, |b| {
            b.completed += 1;
            b.latency_sum_ms = b.latency_sum_ms.saturating_add(rt_ms.max(1));
        });
    }

    /// Records a failed or cancelled request without counting it as a completed pass.
    pub fn record_fail(&mut self) {
        self.settle_inflight();
    }

    /// Settles an admitted slot without recording the call at all.
    ///
    /// Pair this with calls rejected by an outer layer (quota,
    /// breaker) before the shedder admitted them: their latency
    /// must not feed the capacity estimate. Accounting matches
    /// [`Self::record_fail`] (settle only); the distinct name
    /// marks caller intent (external rejection vs own failure).
    pub fn forget(&mut self) {
        self.settle_inflight();
    }

    /// Admission under CPU pressure with linear probabilistic shedding.
    ///
    /// Below the CPU threshold (or below estimated capacity)
    /// admission is deterministic. At or above the threshold the
    /// rejection probability grows linearly with the excess CPU
    /// up to the sampler ceiling; `sample_permille` is the
    /// caller's uniform draw in `0..1000`, so no entropy source
    /// is required here and an absent sampler stays fail-open at
    /// the caller (it simply calls [`Self::allow`] instead).
    pub fn allow_probabilistic(&mut self, now_ms: u64, cpu_milli: u32, sample_permille: u32) -> ShedDecision {
        if cpu_milli < self.cpu_threshold_milli || !self.saturated(now_ms, cpu_milli, self.cpu_threshold_milli) {
            return self.allow_with_threshold(now_ms, cpu_milli, self.cpu_threshold_milli);
        }
        let range = 1_000_u32.saturating_sub(self.cpu_threshold_milli).max(1);
        let excess = cpu_milli.saturating_sub(self.cpu_threshold_milli).min(range);
        let rejection_permille = excess.saturating_mul(1_000) / range;
        if rejection_permille >= 1_000 || sample_permille < rejection_permille {
            ShedDecision::Shed
        } else {
            self.inflight = self.inflight.saturating_add(1);
            ShedDecision::Allow
        }
    }

    #[expect(clippy::cast_precision_loss, reason = "in-flight counts fit the f64 mantissa")]
    #[expect(clippy::as_conversions, reason = "bounded in-flight count conversion for smoothing")]
    fn settle_inflight(&mut self) {
        let current = self.inflight as f64;
        self.smoothed_inflight += (current - self.smoothed_inflight) * self.smoothing;
        self.inflight = self.inflight.saturating_sub(1);
    }

    #[expect(clippy::cast_precision_loss, reason = "in-flight counts fit the f64 mantissa")]
    #[expect(clippy::as_conversions, reason = "bounded in-flight count conversion against capacity")]
    fn saturated(&mut self, now_ms: u64, cpu_milli: u32, threshold_milli: u32) -> bool {
        if cpu_milli < threshold_milli {
            return false;
        }
        let capacity = self.capacity_estimate(now_ms);
        (self.inflight as f64) > capacity && self.smoothed_inflight > capacity
    }

    #[expect(clippy::cast_precision_loss, reason = "bucket pass and latency counters fit the f64 mantissa")]
    #[expect(clippy::as_conversions, reason = "bounded bucket counter conversions for capacity math")]
    fn capacity_estimate(&mut self, now_ms: u64) -> f64 {
        let mut completed = 0_u64;
        let mut latency_sum = 0_u64;
        self.window.fold_live(now_ms, |b| {
            completed += b.completed;
            latency_sum += b.latency_sum_ms;
        });
        if completed == 0 {
            return 1.0;
        }
        let window_secs = (BUCKETS as f64) * (BUCKET_MS as f64) / 1_000.0;
        let throughput = (completed as f64) / window_secs.max(0.001);
        let mean_latency_secs = (latency_sum as f64) / (completed as f64) / 1_000.0;
        (throughput * mean_latency_secs).max(1.0)
    }
}

#[cfg(test)]
mod tests {
    use super::{PressureShedder, ShedDecision};

    #[test]
    fn sheds_only_when_cpu_exceeds_threshold_and_inflight_exceeds_capacity() {
        let mut shedder = PressureShedder::new(900);
        for _ in 0..5 {
            assert_eq!(shedder.allow(100, 500), ShedDecision::Allow);
        }
        for _ in 0..5 {
            shedder.record_pass(110, 5);
        }
        let mut saw_shed = false;
        for i in 0..20 {
            if shedder.allow(200 + i, 950) == ShedDecision::Shed {
                saw_shed = true;
                break;
            }
        }
        assert!(saw_shed, "expected shedding at 95% CPU above capacity");
    }
}
