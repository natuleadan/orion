//! Per-invocation edge bindings and bounded `ExecutionContext::wait_until` (`serverless` feature).

use std::any::{Any, TypeId};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use orion_contracts::ports::BoxFuture;
use tokio::sync::{Notify, Semaphore};

/// Per-invocation bindings bag (string config + typed handles) without global `std::env` mutation.
#[derive(Debug, Default, Clone)]
pub struct InvocationBindings {
    vars: BTreeMap<String, String>,
    typed: BTreeMap<TypeId, Arc<dyn Any + Send + Sync>>,
}

impl InvocationBindings {
    /// Creates an empty per-invocation bindings bag.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            vars: BTreeMap::new(),
            typed: BTreeMap::new(),
        }
    }

    /// Inserts a string binding (e.g. secret, region, stage, binding identifier).
    #[must_use]
    pub fn with_var(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.vars.insert(key.into(), value.into());
        self
    }

    /// Inserts a typed runtime binding (e.g. KV/queue handle scoped to this invocation).
    #[must_use]
    pub fn with_typed<T: Any + Send + Sync + 'static>(mut self, value: T) -> Self {
        self.typed.insert(TypeId::of::<T>(), Arc::new(value));
        self
    }

    /// Looks up a string binding by key.
    #[must_use]
    pub fn var(&self, key: &str) -> Option<&str> {
        self.vars.get(key).map(String::as_str)
    }

    /// Looks up a typed binding by type `T`.
    #[must_use]
    pub fn get<T: Any + Send + Sync + 'static>(&self) -> Option<Arc<T>> {
        self.typed
            .get(&TypeId::of::<T>())
            .and_then(|arc| Arc::clone(arc).downcast::<T>().ok())
    }
}

/// Bounded per-invocation background task tracker (`wait_until` + `drain` before container freeze).
#[derive(Clone)]
pub struct ExecutionContext {
    permits: Arc<Semaphore>,
    in_flight: Arc<AtomicUsize>,
    dropped: Arc<AtomicU64>,
    idle: Arc<Notify>,
}

impl std::fmt::Debug for ExecutionContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExecutionContext")
            .field("in_flight", &self.in_flight.load(Ordering::Acquire))
            .field("dropped", &self.dropped.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

impl Default for ExecutionContext {
    fn default() -> Self {
        Self::new(16)
    }
}

impl ExecutionContext {
    /// Creates an [`ExecutionContext`] permitting at most `max_tasks` concurrent `wait_until` futures.
    #[must_use]
    pub fn new(max_tasks: usize) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(max_tasks.max(1))),
            in_flight: Arc::new(AtomicUsize::new(0)),
            dropped: Arc::new(AtomicU64::new(0)),
            idle: Arc::new(Notify::new()),
        }
    }

    /// Schedules a bounded background future to outlive the response until [`Self::drain`] completes.
    ///
    /// Returns `false` and increments [`Self::dropped_count`] if `max_tasks` is saturated.
    pub fn wait_until(&self, task: BoxFuture<'static, ()>) -> bool {
        let Ok(permit) = Arc::clone(&self.permits).try_acquire_owned() else {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        };
        let in_flight = Arc::clone(&self.in_flight);
        let idle = Arc::clone(&self.idle);
        in_flight.fetch_add(1, Ordering::AcqRel);
        tokio::spawn(async move {
            let _permit = permit;
            let _ = tokio::spawn(task).await;
            if in_flight.fetch_sub(1, Ordering::AcqRel) == 1 {
                idle.notify_waiters();
            }
        });
        true
    }

    /// Number of `wait_until` tasks rejected because the concurrency cap was saturated.
    #[must_use]
    pub fn dropped_count(&self) -> u64 {
        self.dropped.load(Ordering::Acquire)
    }

    /// Waits up to `timeout` for all scheduled `wait_until` tasks to complete.
    pub async fn drain(&self, timeout: Duration) -> bool {
        let wait_fut = async {
            loop {
                let notified = self.idle.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if self.in_flight.load(Ordering::Acquire) == 0 {
                    return;
                }
                notified.await;
            }
        };
        tokio::time::timeout(timeout, wait_fut).await.is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::{ExecutionContext, InvocationBindings};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    #[test]
    fn bindings_store_vars_and_typed_values_and_wait_until_drains_cleanly() {
        let bindings = InvocationBindings::new()
            .with_var("STAGE", "edge-prod")
            .with_typed(42_u32);
        assert_eq!(bindings.var("STAGE"), Some("edge-prod"));
        assert_eq!(bindings.get::<u32>().as_deref(), Some(&42));

        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
        rt.block_on(async {
            let ctx = ExecutionContext::new(1);
            let done = Arc::new(AtomicUsize::new(0));
            let d_c = Arc::clone(&done);
            assert!(ctx.wait_until(Box::pin(async move {
                d_c.fetch_add(1, Ordering::Relaxed);
            })));
            assert!(!ctx.wait_until(Box::pin(async {})), "cap=1 rejects second");
            assert_eq!(ctx.dropped_count(), 1);
            assert!(ctx.drain(Duration::from_secs(1)).await);
            assert_eq!(done.load(Ordering::Relaxed), 1);
        });
    }
}
