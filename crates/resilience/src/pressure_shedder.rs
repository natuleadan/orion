//! Adaptive CPU and concurrency load shedder over [`BucketWindow`].

use crate::bucket_window::BucketWindow;

const DEFAULT_BUCKETS: usize = 50;
const BUCKET_MS: u64 = 100;
const DEFAULT_CPU_MILLI: u32 = 900;
const SMOOTHING: u64 = 1_000;
const FLYING_BETA: f64 = 0.9;

#[derive(Debug, Default, Clone, Copy)]
struct ShedBucket {
    passes: u64,
    rt_sum_ms: u64,
}

/// Decision returned by [`PressureShedder::allow`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ShedDecision {
    /// Request admitted; caller should call `record_pass` or `record_fail` when done.
    Allow,
    /// Node is overloaded; caller should reject immediately with HTTP `503`.
    Shed,
}

/// Adaptive node-protection load shedder combining CPU threshold, RT EWMA, and max pass rate.
#[derive(Debug, Clone)]
pub struct PressureShedder {
    cpu_threshold_milli: u32,
    window: BucketWindow<ShedBucket>,
    flying: u64,
    avg_flying: f64,
    overload_since_ms: Option<u64>,
}

impl Default for PressureShedder {
    fn default() -> Self {
        Self::new(DEFAULT_CPU_MILLI)
    }
}

impl PressureShedder {
    /// Creates an adaptive shedder with `cpu_threshold_milli` (`900` = `90%`).
    #[must_use]
    pub fn new(cpu_threshold_milli: u32) -> Self {
        Self {
            cpu_threshold_milli: cpu_threshold_milli.clamp(100, 1_000),
            window: BucketWindow::new(DEFAULT_BUCKETS, BUCKET_MS),
            flying: 0,
            avg_flying: 0.0,
            overload_since_ms: None,
        }
    }

    /// Evaluates admission at `now_ms` given current `cpu_milli` (`0..=1000`).
    pub fn allow(&mut self, now_ms: u64, cpu_milli: u32) -> ShedDecision {
        let overloaded = self.is_overloaded(now_ms, cpu_milli);
        if overloaded {
            self.overload_since_ms = Some(now_ms);
            return ShedDecision::Shed;
        }
        self.flying = self.flying.saturating_add(1);
        ShedDecision::Allow
    }

    /// Records a completed request with latency `rt_ms` at `now_ms`.
    pub fn record_pass(&mut self, now_ms: u64, rt_ms: u64) {
        self.finish_flight();
        self.window.update_current(now_ms, |b| {
            b.passes += 1;
            b.rt_sum_ms = b.rt_sum_ms.saturating_add(rt_ms.max(1));
        });
    }

    /// Records a failed or cancelled request without counting it as a healthy pass.
    pub fn record_fail(&mut self) {
        self.finish_flight();
    }

    #[expect(clippy::cast_precision_loss, reason = "in-flight counts fit the f64 mantissa")]
    #[expect(clippy::as_conversions, reason = "bounded in-flight count conversion for EWMA")]
    fn finish_flight(&mut self) {
        self.avg_flying = self.avg_flying * FLYING_BETA + (self.flying as f64) * (1.0 - FLYING_BETA);
        self.flying = self.flying.saturating_sub(1);
    }

    #[expect(clippy::cast_precision_loss, reason = "in-flight counts fit the f64 mantissa")]
    #[expect(clippy::as_conversions, reason = "bounded in-flight count conversion against capacity")]
    fn is_overloaded(&mut self, now_ms: u64, cpu_milli: u32) -> bool {
        let cpu_hot = cpu_milli >= self.cpu_threshold_milli;
        let cooling = self
            .overload_since_ms
            .is_some_and(|t| now_ms.saturating_sub(t) < SMOOTHING);
        if !cpu_hot && !cooling {
            return false;
        }
        let max_flight = self.max_flight(now_ms);
        (self.flying as f64) > max_flight && self.avg_flying > max_flight
    }

    #[expect(clippy::cast_precision_loss, reason = "bucket pass and latency counters fit the f64 mantissa")]
    #[expect(clippy::as_conversions, reason = "bounded bucket counter conversions for capacity math")]
    fn max_flight(&mut self, now_ms: u64) -> f64 {
        let mut max_passes = 1_u64;
        let mut min_avg_rt_ms = 1_000.0_f64;
        self.window.reduce(now_ms, |b| {
            if b.passes > 0 {
                max_passes = max_passes.max(b.passes);
                let avg_rt = (b.rt_sum_ms as f64) / (b.passes as f64);
                min_avg_rt_ms = min_avg_rt_ms.min(avg_rt.max(1.0));
            }
        });
        let passes_per_sec = (max_passes as f64) * (1_000.0 / BUCKET_MS as f64);
        (passes_per_sec * (min_avg_rt_ms / 1_000.0)).max(1.0)
    }
}

#[cfg(test)]
mod tests {
    use super::{PressureShedder, ShedDecision};

    #[test]
    fn sheds_only_when_cpu_exceeds_threshold_and_inflight_exceeds_capacity() {
        let mut shedder = PressureShedder::new(900);
        // Normal CPU admits requests even under load.
        for _ in 0..5 {
            assert_eq!(shedder.allow(100, 500), ShedDecision::Allow);
        }
        for _ in 0..5 {
            shedder.record_pass(110, 5);
        }
        // Hot CPU + high inflight triggers Shed.
        let mut saw_shed = false;
        for i in 0..20 {
            if shedder.allow(200 + i, 950) == ShedDecision::Shed {
                saw_shed = true;
                break;
            }
        }
        assert!(saw_shed, "expected shedding at 95% CPU above max_flight");
    }
}
