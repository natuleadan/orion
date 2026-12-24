//! Fixed-bucket O(1) latency summary with bounded quantile estimation.
//!
//! Uses a static logarithmic-like millisecond bucket table so memory is
//! constant per summary and quantile queries run in O(1) over the fixed
//! bucket array without dynamic sample storage.

use alloc::fmt::Write as _;
use alloc::string::String;

/// Fixed millisecond upper bounds for [`BoundedSummary`] buckets.
pub const SUMMARY_BUCKET_BOUNDS_MS: [u64; 12] = [
    1, 5, 10, 25, 50, 100, 250, 500, 1_000, 2_500, 5_000, 10_000,
];

/// Fixed-memory duration summary supporting O(1) quantile estimation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoundedSummary {
    buckets: [u64; 13],
    count: u64,
    sum_ms: u64,
}

impl Default for BoundedSummary {
    fn default() -> Self {
        Self::new()
    }
}

impl BoundedSummary {
    /// Creates an empty summary with zeroed buckets.
    #[must_use]
    pub const fn new() -> Self {
        Self { buckets: [0; 13], count: 0, sum_ms: 0 }
    }

    /// Records one duration sample in milliseconds.
    pub fn observe(&mut self, duration_ms: u64) {
        self.count = self.count.saturating_add(1);
        self.sum_ms = self.sum_ms.saturating_add(duration_ms);
        let idx = SUMMARY_BUCKET_BOUNDS_MS
            .iter()
            .position(|&bound| duration_ms <= bound)
            .unwrap_or(SUMMARY_BUCKET_BOUNDS_MS.len());
        self.buckets[idx] = self.buckets[idx].saturating_add(1);
    }

    /// Returns total recorded observations.
    #[must_use]
    pub const fn count(&self) -> u64 {
        self.count
    }

    /// Returns cumulative sum of recorded durations in milliseconds.
    #[must_use]
    pub const fn sum(&self) -> u64 {
        self.sum_ms
    }

    /// Returns the bucket upper bound for `permille` (`0..=1000`, e.g. `950` = p95).
    ///
    /// Returns `None` when no samples have been recorded or `permille > 1000`.
    #[must_use]
    pub fn quantile_permille(&self, permille: u16) -> Option<u64> {
        if self.count == 0 || permille > 1_000 {
            return None;
        }
        let target = u64::try_from(
            (u128::from(self.count) * u128::from(permille)).div_ceil(1_000),
        )
        .unwrap_or(self.count)
        .max(1);
        let mut cumulative = 0_u64;
        for (idx, &bucket_count) in self.buckets.iter().enumerate() {
            cumulative = cumulative.saturating_add(bucket_count);
            if cumulative >= target {
                return Some(
                    SUMMARY_BUCKET_BOUNDS_MS
                        .get(idx)
                        .copied()
                        .unwrap_or(SUMMARY_BUCKET_BOUNDS_MS[SUMMARY_BUCKET_BOUNDS_MS.len() - 1]),
                );
            }
        }
        Some(SUMMARY_BUCKET_BOUNDS_MS[SUMMARY_BUCKET_BOUNDS_MS.len() - 1])
    }

    /// Renders p50/p90/p99 estimate lines in Prometheus summary form.
    ///
    /// Each line carries the estimated bound in milliseconds at
    /// the labeled quantile; quantiles are skipped while the
    /// corresponding percentile has no observation yet.
    #[must_use]
    pub fn render_prometheus_quantiles(&self, metric_name: &str, labels: &str) -> String {
        let comma = if labels.is_empty() { "" } else { "," };
        let mut out = String::new();
        for (label, permille) in [("0.5", 500_u16), ("0.9", 900_u16), ("0.99", 990_u16)] {
            if let Some(value) = self.quantile_permille(permille) {
                let _ = writeln!(out, "{metric_name}{{{labels}{comma}quantile=\"{label}\"}} {value}");
            }
        }
        out
    }

    /// Renders this summary as a Prometheus histogram/summary-style bucket family.
    #[must_use]
    pub fn render_prometheus(&self, metric_name: &str, labels: &str) -> String {
        let mut out = String::new();
        let mut cumulative = 0_u64;
        let comma = if labels.is_empty() { "" } else { "," };
        for (idx, bound) in SUMMARY_BUCKET_BOUNDS_MS.iter().enumerate() {
            cumulative = cumulative.saturating_add(self.buckets[idx]);
            let _ = writeln!(
                out,
                "{metric_name}_bucket{{{labels}{comma}le=\"{bound}\"}} {cumulative}"
            );
        }
        cumulative = cumulative.saturating_add(self.buckets[SUMMARY_BUCKET_BOUNDS_MS.len()]);
        let _ = writeln!(out, "{metric_name}_bucket{{{labels}{comma}le=\"+Inf\"}} {cumulative}");
        if labels.is_empty() {
            let _ = writeln!(out, "{metric_name}_sum {}", self.sum_ms);
            let _ = writeln!(out, "{metric_name}_count {}", self.count);
        } else {
            let _ = writeln!(out, "{metric_name}_sum{{{labels}}} {}", self.sum_ms);
            let _ = writeln!(out, "{metric_name}_count{{{labels}}} {}", self.count);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::BoundedSummary;

    #[test]
    fn quantile_permille_returns_expected_bounds_in_constant_space() {
        let mut summary = BoundedSummary::new();
        assert_eq!(summary.quantile_permille(500), None);
        for ms in [2_u64, 4, 8, 20, 45, 90, 200, 400, 900, 2_000] {
            summary.observe(ms);
        }
        assert_eq!(summary.count(), 10);
        assert_eq!(summary.sum(), 3_669);
        assert_eq!(summary.quantile_permille(500), Some(50));
        assert_eq!(summary.quantile_permille(900), Some(1_000));
        assert_eq!(summary.quantile_permille(990), Some(2_500));
        assert_eq!(summary.quantile_permille(1_001), None);

        let prom = summary.render_prometheus("orion_op_duration_ms", "route=\"/orders\"");
        assert!(prom.contains("orion_op_duration_ms_bucket{route=\"/orders\",le=\"50\"} 5\n"));
        assert!(prom.contains("orion_op_duration_ms_bucket{route=\"/orders\",le=\"+Inf\"} 10\n"));
        assert!(prom.contains("orion_op_duration_ms_count{route=\"/orders\"} 10\n"));
    }

    #[test]
    fn quantile_render_emits_labeled_lines() {
        let mut summary = BoundedSummary::new();
        for value in [10_u64, 20, 30, 40] {
            summary.observe(value);
        }
        let rendered = summary.render_prometheus_quantiles("latency_ms", "route=\"/x\"");
        assert!(rendered.contains("quantile=\"0.5\""), "{rendered}");
        assert!(rendered.contains("quantile=\"0.9\""), "{rendered}");
        assert!(rendered.contains("quantile=\"0.99\""), "{rendered}");
        let empty = BoundedSummary::new().render_prometheus_quantiles("latency_ms", "");
        assert!(empty.is_empty(), "no observations render nothing: {empty}");
    }
}
