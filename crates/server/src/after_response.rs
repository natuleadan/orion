//! Bounded post-flush `after_response` hook runner with shutdown drain.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use orion_contracts::ports::BoxFuture;
use tokio::sync::{Notify, Semaphore};

/// Metadata delivered to an `after_response` hook once the wire response is flushed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AfterResponseEvent {
    /// Correlated request identifier.
    pub request_id: String,
    /// HTTP method token.
    pub method: String,
    /// Request path.
    pub path: String,
    /// Recorded HTTP status code.
    pub status: u16,
    /// Elapsed exchange duration in milliseconds.
    pub elapsed_ms: u64,
    /// Response payload size in bytes.
    pub response_bytes: u64,
    /// Optional error code if the exchange failed.
    pub error_code: Option<String>,
}

/// Async post-flush hook callback.
pub type AfterResponseHookFn =
    Arc<dyn Fn(AfterResponseEvent) -> BoxFuture<'static, ()> + Send + Sync>;

/// Bounded concurrency runner for post-flush `after_response` hooks with graceful drain.
#[derive(Clone)]
pub struct AfterResponseRunner {
    hook: AfterResponseHookFn,
    permits: Arc<Semaphore>,
    in_flight: Arc<AtomicUsize>,
    dropped: Arc<AtomicU64>,
    idle: Arc<Notify>,
}

impl std::fmt::Debug for AfterResponseRunner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AfterResponseRunner")
            .field("in_flight", &self.in_flight.load(Ordering::Acquire))
            .field("dropped", &self.dropped.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

impl AfterResponseRunner {
    /// Creates a runner bounded to at most `max_in_flight` concurrent tasks (clamped to `>= 1`).
    #[must_use]
    pub fn new(hook: AfterResponseHookFn, max_in_flight: usize) -> Self {
        let cap = max_in_flight.max(1);
        Self {
            hook,
            permits: Arc::new(Semaphore::new(cap)),
            in_flight: Arc::new(AtomicUsize::new(0)),
            dropped: Arc::new(AtomicU64::new(0)),
            idle: Arc::new(Notify::new()),
        }
    }

    /// Spawns one post-flush hook task if a permit is immediately available; drops and counts otherwise.
    pub fn dispatch(&self, event: AfterResponseEvent) -> bool {
        let Ok(permit) = Arc::clone(&self.permits).try_acquire_owned() else {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        };
        let hook = Arc::clone(&self.hook);
        let in_flight = Arc::clone(&self.in_flight);
        let idle = Arc::clone(&self.idle);
        in_flight.fetch_add(1, Ordering::AcqRel);
        tokio::spawn(async move {
            let _permit = permit;
            let _ = tokio::spawn(async move { hook(event).await }).await;
            if in_flight.fetch_sub(1, Ordering::AcqRel) == 1 {
                idle.notify_waiters();
            }
        });
        true
    }

    /// Number of tasks dropped because `max_in_flight` was saturated.
    #[must_use]
    pub fn dropped_count(&self) -> u64 {
        self.dropped.load(Ordering::Acquire)
    }

    /// Waits up to `timeout` for all currently running post-flush hooks to finish.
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
    use super::{AfterResponseEvent, AfterResponseRunner};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    fn sample_event() -> AfterResponseEvent {
        AfterResponseEvent {
            request_id: String::from("req-1"),
            method: String::from("GET"),
            path: String::from("/ok"),
            status: 200,
            elapsed_ms: 2,
            response_bytes: 12,
            error_code: None,
        }
    }

    #[test]
    fn bounds_in_flight_hooks_and_drains_cleanly() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
        rt.block_on(async {
            let ran = Arc::new(AtomicUsize::new(0));
            let ran_c = Arc::clone(&ran);
            let runner = AfterResponseRunner::new(
                Arc::new(move |_ev| {
                    let r = Arc::clone(&ran_c);
                    Box::pin(async move {
                        r.fetch_add(1, Ordering::Relaxed);
                    })
                }),
                1,
            );
            assert!(runner.dispatch(sample_event()));
            assert!(!runner.dispatch(sample_event()), "second immediate dispatch overflows cap=1");
            assert_eq!(runner.dropped_count(), 1);
            assert!(runner.drain(Duration::from_secs(2)).await);
            assert_eq!(ran.load(Ordering::Relaxed), 1);
        });
    }
}
