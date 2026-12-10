//! Error-budget calculation over RED counter windows.
//!
//! Computes how much of a target error budget a window between two
//! snapshots consumed, using only integer permille arithmetic so the
//! result is identical on every platform. A window with no observed
//! requests reports no budget at all instead of inventing one.

use crate::metrics::RedSnapshot;

/// Error budget consumed by one window between two snapshots.
///
/// Returned by [`error_budget`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub struct SloReport {
    /// Requests observed inside the window.
    pub window_requests: u64,
    /// Server errors observed inside the window.
    pub window_errors: u64,
    /// Errors allowed by the target inside this window.
    pub allowed_errors: u64,
    /// Errors still available; negative once the budget is exhausted.
    pub remaining_errors: i64,
    /// Whether the window errors exceed the allowance.
    pub exhausted: bool,
}

/// Computes the error budget between two snapshots at `target_permille`.
///
/// The allowance floors: `allowed = window_requests * target_permille / 1000`
/// with integer division. Returns `None` when the target is invalid
/// (`target_permille >= 1000`), when either counter rolled back, or
/// when the window observed no requests.
///
/// ```
/// use orion_contracts::metrics_slo::error_budget;
/// use orion_contracts::RedMetrics;
///
/// let metrics = RedMetrics::new();
/// for _ in 0..99 {
///     metrics.record(200, 1);
/// }
/// metrics.record(503, 1);
/// let empty = RedMetrics::new();
/// assert!(
///     error_budget(&empty.snapshot(), &metrics.snapshot(), 20).is_some_and(|report| {
///         report.window_requests == 100 && report.remaining_errors == 1 && !report.exhausted
///     }),
///     "valid window yields a report"
/// );
/// ```
#[must_use]
pub fn error_budget(
    before: &RedSnapshot,
    after: &RedSnapshot,
    target_permille: u32,
) -> Option<SloReport> {
    if target_permille >= 1_000 {
        return None;
    }
    let window_requests = after.requests.checked_sub(before.requests)?;
    if window_requests == 0 {
        return None;
    }
    let window_errors = after.errors.checked_sub(before.errors)?;
    let allowed_errors = u64::try_from(
        u128::from(window_requests) * u128::from(target_permille) / 1_000,
    )
    .unwrap_or(u64::MAX);
    let remaining_errors = i64::try_from(
        i128::from(allowed_errors) - i128::from(window_errors),
    )
    .unwrap_or(if window_errors > allowed_errors { i64::MIN } else { i64::MAX });
    Some(SloReport {
        window_requests,
        window_errors,
        allowed_errors,
        remaining_errors,
        exhausted: window_errors > allowed_errors,
    })
}

#[cfg(test)]
mod tests {
    use super::error_budget;
    use crate::metrics::{RedMetrics, RedSnapshot};

    fn snapshot(requests: u64, errors: u64) -> RedSnapshot {
        RedSnapshot { requests, errors, duration_ms: 0 }
    }

    #[test]
    fn zero_traffic_invents_no_budget() {
        let empty = snapshot(0, 0);
        assert_eq!(error_budget(&empty, &empty, 20), None);
        assert_eq!(error_budget(&snapshot(10, 1), &snapshot(10, 1), 20), None);
    }

    #[test]
    fn counter_rollback_yields_no_budget() {
        assert_eq!(error_budget(&snapshot(100, 5), &snapshot(50, 1), 20), None);
    }

    #[test]
    fn invalid_target_yields_no_budget() {
        assert_eq!(error_budget(&snapshot(0, 0), &snapshot(100, 1), 1_000), None);
        assert_eq!(error_budget(&snapshot(0, 0), &snapshot(100, 1), 5_000), None);
    }

    #[test]
    fn remaining_budget_counts_down_exactly() {
        let report = error_budget(&snapshot(1_000, 10), &snapshot(2_000, 18), 20)
            .expect("valid window and target");
        assert_eq!(report.window_requests, 1_000);
        assert_eq!(report.window_errors, 8);
        assert_eq!(report.allowed_errors, 20);
        assert_eq!(report.remaining_errors, 12);
        assert!(!report.exhausted);
    }

    #[test]
    fn exhausted_budget_reports_negative_remaining() {
        let metrics = RedMetrics::new();
        for _ in 0..97 {
            metrics.record(200, 1);
        }
        for _ in 0..3 {
            metrics.record(503, 1);
        }
        let report = error_budget(&snapshot(0, 0), &metrics.snapshot(), 20)
            .expect("valid window and target");
        assert_eq!(report.window_errors, 3);
        assert_eq!(report.allowed_errors, 2);
        assert_eq!(report.remaining_errors, -1);
        assert!(report.exhausted);
    }

    #[test]
    fn boundary_targets_zero_and_999_are_exact() {
        let zero_target = error_budget(&snapshot(0, 0), &snapshot(100, 0), 0)
            .expect("zero target is valid");
        assert_eq!(zero_target.allowed_errors, 0);
        assert_eq!(zero_target.remaining_errors, 0);
        assert!(!zero_target.exhausted);
        let zero_target_err = error_budget(&snapshot(0, 0), &snapshot(100, 1), 0)
            .expect("zero target is valid");
        assert!(zero_target_err.exhausted);
        assert_eq!(zero_target_err.remaining_errors, -1);

        let near_full = error_budget(&snapshot(0, 0), &snapshot(100, 99), 999)
            .expect("999 permille is valid");
        assert_eq!(near_full.allowed_errors, 99);
        assert_eq!(near_full.remaining_errors, 0);
        assert!(!near_full.exhausted);
    }

    #[test]
    fn allowance_floors_and_errors_rollback_yields_none() {
        let floored = error_budget(&snapshot(0, 0), &snapshot(49, 0), 20)
            .expect("valid window and target");
        assert_eq!(floored.allowed_errors, 0, "49 * 20 / 1000 floors to zero");
        assert_eq!(
            error_budget(&snapshot(0, 5), &snapshot(100, 3), 20),
            None,
            "errors-only rollback yields no budget"
        );
    }

    #[test]
    fn public_types_are_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<super::SloReport>();
    }

    #[test]
    fn same_inputs_produce_identical_report() {
        let first = error_budget(&snapshot(5, 1), &snapshot(1_005, 11), 10);
        let second = error_budget(&snapshot(5, 1), &snapshot(1_005, 11), 10);
        assert_eq!(first, second);
    }
}
