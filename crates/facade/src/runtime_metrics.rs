//! Stable snapshot of the active runtime's scheduler metrics.

/// Snapshot of the stable scheduling metrics of the executing runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct RuntimeMetricsSnapshot {
    /// Worker threads configured for the runtime.
    pub workers: usize,
    /// Tasks currently alive in the runtime.
    pub alive_tasks: usize,
    /// Tasks waiting in the global inject queue.
    pub global_queue_depth: usize,
}

/// Returns a snapshot of the active runtime metrics, or `None` outside a runtime.
///
/// # Examples
///
/// ```
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use orion_facade::{RuntimeTuning, runtime_metrics};
/// let runtime = RuntimeTuning::new().with_worker_threads(1).build_runtime()?;
/// runtime.block_on(async {
///     let snapshot = runtime_metrics();
///     assert!(snapshot.is_some(), "inside a runtime the snapshot exists");
/// });
/// runtime.shutdown_timeout(std::time::Duration::from_millis(10));
/// # Ok(())
/// # }
/// ```
#[must_use]
pub fn runtime_metrics() -> Option<RuntimeMetricsSnapshot> {
    let handle = tokio::runtime::Handle::try_current().ok()?;
    let metrics = handle.metrics();
    Some(RuntimeMetricsSnapshot {
        workers: metrics.num_workers(),
        alive_tasks: metrics.num_alive_tasks(),
        global_queue_depth: metrics.global_queue_depth(),
    })
}

#[cfg(test)]
mod tests {
    use super::runtime_metrics;

    #[test]
    fn snapshot_is_none_outside_a_runtime() {
        assert!(runtime_metrics().is_none(), "no runtime context yields no snapshot");
    }

    #[tokio::test]
    async fn snapshot_reports_stable_runtime_metrics_inside() {
        let pending = tokio::spawn(std::future::pending::<()>());
        tokio::task::yield_now().await;
        let snapshot = runtime_metrics().expect("inside a runtime");
        assert!(snapshot.workers >= 1, "at least one worker: {}", snapshot.workers);
        assert!(snapshot.alive_tasks >= 1, "a spawned pending task is alive: {}", snapshot.alive_tasks);
        assert!(snapshot.global_queue_depth <= 10_000, "global queue depth is bounded: {}", snapshot.global_queue_depth);
        pending.abort();
    }
}
