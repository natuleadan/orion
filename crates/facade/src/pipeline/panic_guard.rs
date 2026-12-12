//! Safe panic boundary (`catch_unwind`) and RAII idempotency lease guard.
//!
//! Ensures handler, interceptor, and filter panics are converted into a
//! deterministic `500` [`DomainError`] without unwinding past resource cleanup,
//! and guarantees in-flight idempotency leases release on cancellation/unwind.

use std::future::Future;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use orion_contracts::{DomainError, ErrorKind};
use orion_resilience::IdempotencyGuard;

/// Returns the canonical error produced when a user future panics.
pub(crate) fn panic_domain_error() -> DomainError {
    DomainError::new(
        ErrorKind::Internal,
        "PIPELINE_PANIC",
        "request handler panicked",
    )
}

/// Future wrapper catching panics on each poll without `unsafe`.
pub(crate) struct CatchUnwindFuture<F>(F);

impl<F> CatchUnwindFuture<F> {
    /// Wraps an `Unpin` future (such as `BoxFuture`) in a panic boundary.
    pub(crate) const fn new(inner: F) -> Self {
        Self(inner)
    }
}

impl<F: Future + Unpin> Future for CatchUnwindFuture<F> {
    type Output = std::thread::Result<F::Output>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let inner = &mut self.as_mut().get_mut().0;
        match catch_unwind(AssertUnwindSafe(|| Pin::new(inner).poll(cx))) {
            Ok(Poll::Pending) => Poll::Pending,
            Ok(Poll::Ready(output)) => Poll::Ready(Ok(output)),
            Err(payload) => Poll::Ready(Err(payload)),
        }
    }
}

/// Runs a synchronous factory and polls its `Unpin` future under `catch_unwind`.
pub(crate) async fn catch_future<F, T>(make: impl FnOnce() -> F) -> Result<T, DomainError>
where
    F: Future<Output = T> + Unpin,
{
    let future = catch_unwind(AssertUnwindSafe(make)).map_err(|_payload| panic_domain_error())?;
    CatchUnwindFuture::new(future)
        .await
        .map_err(|_payload| panic_domain_error())
}

/// Releases an active idempotency key on `Drop` unless explicitly disarmed.
pub(super) struct IdempotencyLeaseGuard {
    store: Option<Arc<Mutex<IdempotencyGuard>>>,
    key: String,
}

impl IdempotencyLeaseGuard {
    /// Arms a drop guard for an in-flight `key`.
    pub(super) const fn new(store: Arc<Mutex<IdempotencyGuard>>, key: String) -> Self {
        Self {
            store: Some(store),
            key,
        }
    }

    /// Disarms the guard after `complete_idempotency` or `release_idempotency`.
    pub(super) fn disarm(&mut self) {
        self.store = None;
    }
}

impl Drop for IdempotencyLeaseGuard {
    fn drop(&mut self) {
        if let Some(store) = self.store.take()
            && let Ok(mut guard) = store.lock()
        {
            guard.release(&self.key);
        }
    }
}
