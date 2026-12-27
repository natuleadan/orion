//! Cooperative yielding for long CPU-bound handlers.

/// Yields control back to the runtime once the task's cooperative budget is exhausted.
///
/// Call this inside long CPU-bound loops; runtime resources (sockets, timers,
/// channels) already participate in the same budget automatically.
///
/// # Examples
///
/// ```
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use orion_server::{RuntimeTuning, cooperative};
/// let runtime = RuntimeTuning::new().with_worker_threads(1).build_runtime()?;
/// runtime.block_on(async {
///     for _ in 0..1_000 {
///         cooperative::checkpoint().await;
///     }
/// });
/// runtime.shutdown_timeout(std::time::Duration::from_millis(10));
/// # Ok(())
/// # }
/// ```
pub async fn checkpoint() {
    tokio::task::coop::consume_budget().await;
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn checkpoint_yields_to_other_tasks() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("current-thread runtime");
        runtime.block_on(async {
            let flag = Arc::new(AtomicBool::new(false));
            let setter = Arc::clone(&flag);
            let task = tokio::spawn(async move {
                setter.store(true, Ordering::Release);
            });
            let mut observed = false;
            for _ in 0..10_000 {
                super::checkpoint().await;
                if flag.load(Ordering::Acquire) {
                    observed = true;
                    break;
                }
            }
            assert!(observed, "checkpoint must yield before the loop ends");
            task.await.expect("setter task");
        });
    }
}
