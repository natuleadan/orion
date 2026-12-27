//! Cancel-safe unit-of-work helpers for abrupt request cancellation.

use alloc::boxed::Box;
use core::future::Future;

use super::UnitOfWork;
use crate::context::CancellationToken;
use crate::error::{DomainError, ErrorKind};

/// Unit of work that can revert synchronously when a request disappears.
pub trait CancelSafeUnitOfWork: UnitOfWork {
    /// Marks the work reverted without awaiting I/O or committing.
    fn revert_on_cancel(&mut self);
}

/// Owns a unit of work and reverts it when dropped before confirmation.
#[must_use = "dropping this guard reverts the unit of work"]
pub struct CancelGuard<T: CancelSafeUnitOfWork> {
    work: Option<Box<T>>,
    confirmed: bool,
}

impl<T> core::fmt::Debug for CancelGuard<T>
where
    T: CancelSafeUnitOfWork,
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CancelGuard")
            .field("confirmed", &self.confirmed)
            .finish_non_exhaustive()
    }
}

impl<T: CancelSafeUnitOfWork> CancelGuard<T> {
    /// Wraps `work` so an early drop reverts it without committing.
    pub const fn new(work: Box<T>) -> Self {
        Self {
            work: Some(work),
            confirmed: false,
        }
    }

    /// Commits the work and consumes the guard so `Drop` cannot revert it.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when the transaction cannot be committed.
    ///
    /// # Examples
    ///
    /// Committing consumes the guard, so a second commit cannot compile:
    ///
    /// ```compile_fail,E0382
    /// use orion_contracts::{CancelGuard, CancelSafeUnitOfWork, DomainError, UnitOfWork};
    /// use orion_contracts::BoxFuture;
    ///
    /// struct DemoWork;
    ///
    /// impl UnitOfWork for DemoWork {
    ///     fn commit(self: Box<Self>) -> BoxFuture<'static, Result<(), DomainError>> {
    ///         Box::pin(async { Ok(()) })
    ///     }
    ///     fn rollback(self: Box<Self>) -> BoxFuture<'static, Result<(), DomainError>> {
    ///         Box::pin(async { Ok(()) })
    ///     }
    ///     fn as_any_mut(&mut self) -> &mut dyn core::any::Any {
    ///         self
    ///     }
    /// }
    ///
    /// impl CancelSafeUnitOfWork for DemoWork {
    ///     fn revert_on_cancel(&mut self) {}
    /// }
    ///
    /// let guard = CancelGuard::new(Box::new(DemoWork));
    /// let _first = guard.commit();
    /// let _second = guard.commit();
    /// ```
    pub async fn commit(mut self) -> Result<(), DomainError> {
        let Some(work) = self.work.take() else {
            return Err(DomainError::new(
                ErrorKind::Internal,
                "CANCEL_GUARD_CONSUMED",
                "cancel guard was already consumed",
            ));
        };
        self.confirmed = true;
        work.commit().await
    }

    /// Explicitly reverts the work and consumes the guard.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when the transaction cannot be rolled back.
    pub async fn revert(mut self) -> Result<(), DomainError> {
        let Some(mut work) = self.work.take() else {
            return Err(DomainError::new(
                ErrorKind::Internal,
                "CANCEL_GUARD_CONSUMED",
                "cancel guard was already consumed",
            ));
        };
        work.revert_on_cancel();
        work.rollback().await
    }
}

impl<T> Drop for CancelGuard<T>
where
    T: CancelSafeUnitOfWork,
{
    fn drop(&mut self) {
        if !self.confirmed && let Some(work) = self.work.as_mut() {
            work.revert_on_cancel();
        }
    }
}

/// Runs `operation` with cancel-safe ownership of `work`.
///
/// The returned guard must be committed explicitly; dropping it, an operation
/// error, or a cancellation request all revert the work without confirming it.
///
/// # Errors
///
/// Returns [`DomainError`] when the operation fails or cancellation was observed.
pub async fn revert_on_cancel<T, F, Fut, R>(
    work: Box<T>,
    cancellation: &CancellationToken,
    operation: F,
) -> Result<(R, CancelGuard<T>), DomainError>
where
    T: CancelSafeUnitOfWork,
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<R, DomainError>>,
{
    let guard = CancelGuard::new(work);
    let value = operation().await?;
    if cancellation.is_cancelled() {
        return Err(DomainError::new(
            ErrorKind::Cancelled,
            "REQUEST_CANCELLED",
            "request cancelled during operation",
        ));
    }
    Ok((value, guard))
}
