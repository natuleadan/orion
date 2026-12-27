//! Cooperative cancellation token with an awaitable wait future.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, Ordering};
#[cfg(feature = "std")]
use core::sync::atomic::AtomicU64;

#[cfg(feature = "std")]
static NEXT_WAITER_ID: AtomicU64 = AtomicU64::new(1);

/// Cooperative cancellation signal safe to share across async tasks.
#[derive(Debug, Clone)]
pub struct CancellationToken {
    cancelled: Arc<AtomicBool>,
    parent: Option<Arc<Self>>,
    #[cfg(feature = "std")]
    waiters: Arc<std::sync::Mutex<alloc::vec::Vec<(u64, std::task::Waker)>>>,
}

impl CancellationToken {
    /// Creates a new uncancelled token.
    pub fn new() -> Self {
        Self {
            cancelled: Arc::new(AtomicBool::new(false)),
            parent: None,
            #[cfg(feature = "std")]
            waiters: Arc::new(std::sync::Mutex::new(alloc::vec::Vec::new())),
        }
    }

    /// Creates an isolated child token that observes cancellation from `self`
    /// without propagating child cancellations back up to the parent or siblings.
    #[must_use]
    pub fn child(&self) -> Self {
        Self {
            cancelled: Arc::new(AtomicBool::new(false)),
            parent: Some(Arc::new(self.clone())),
            #[cfg(feature = "std")]
            waiters: Arc::new(std::sync::Mutex::new(alloc::vec::Vec::new())),
        }
    }

    /// Triggers cancellation for all clones of this token.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        #[cfg(feature = "std")]
        {
            let drained = match self.waiters.lock() {
                Ok(mut waiters) => core::mem::take(&mut *waiters),
                Err(poisoned) => core::mem::take(&mut *poisoned.into_inner()),
            };
            for (_, waker) in drained {
                waker.wake();
            }
        }
    }

    /// Returns `true` when both tokens share the same underlying signal.
    #[must_use]
    pub fn same_token(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.cancelled, &other.cancelled)
    }

    /// Returns `true` if cancellation has been requested on this token or an ancestor.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        let mut current = Some(self);
        while let Some(token) = current {
            if token.cancelled.load(Ordering::Acquire) {
                return true;
            }
            current = token.parent.as_deref();
        }
        false
    }

    /// Waits until this token or an ancestor is cancelled.
    ///
    /// Requires the `std` feature; polling [`Self::is_cancelled`] remains
    /// available on every target.
    ///
    /// # Examples
    ///
    /// ```rust
    /// # use orion_contracts::CancellationToken;
    /// use core::pin::pin;
    /// use core::task::{Context, Poll, Waker};
    ///
    /// # async fn run() {
    /// let token = CancellationToken::new();
    /// let mut wait = pin!(token.wait());
    /// let waker = Waker::noop();
    /// let mut cx = Context::from_waker(waker);
    /// assert!(wait.as_mut().poll(&mut cx).is_pending());
    /// token.cancel();
    /// assert!(wait.as_mut().poll(&mut cx).is_ready());
    /// # }
    /// # run();
    /// ```
    #[cfg(feature = "std")]
    pub fn wait(&self) -> impl core::future::Future<Output = ()> + '_ {
        CancelWait {
            token: self.clone(),
            waiter_id: None,
            registered: None,
        }
    }
}

impl Default for CancellationToken {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "std")]
struct CancelWait {
    token: CancellationToken,
    waiter_id: Option<u64>,
    registered: Option<std::task::Waker>,
}

#[cfg(feature = "std")]
impl CancelWait {
    fn deregister(&mut self) {
        let Some(target_id) = self.waiter_id.take() else {
            return;
        };
        let mut current: Option<&CancellationToken> = Some(&self.token);
        while let Some(token) = current {
            let mut waiters = match token.waiters.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            waiters.retain(|(id, _)| *id != target_id);
            current = token.parent.as_deref();
        }
    }
}

#[cfg(feature = "std")]
impl Drop for CancelWait {
    fn drop(&mut self) {
        self.deregister();
    }
}

#[cfg(feature = "std")]
impl core::future::Future for CancelWait {
    type Output = ();

    fn poll(mut self: core::pin::Pin<&mut Self>, cx: &mut core::task::Context<'_>) -> core::task::Poll<()> {
        if self.token.is_cancelled() {
            self.deregister();
            return core::task::Poll::Ready(());
        }
        let needs_registration = match &self.registered {
            Some(waker) => !waker.will_wake(cx.waker()),
            None => true,
        };
        if needs_registration {
            self.deregister();
            let id = NEXT_WAITER_ID.fetch_add(1, Ordering::Relaxed);
            let mut current: Option<&CancellationToken> = Some(&self.token);
            while let Some(token) = current {
                let mut waiters = match token.waiters.lock() {
                    Ok(guard) => guard,
                    Err(poisoned) => poisoned.into_inner(),
                };
                waiters.push((id, cx.waker().clone()));
                current = token.parent.as_deref();
            }
            self.waiter_id = Some(id);
            self.registered = Some(cx.waker().clone());
            if self.token.is_cancelled() {
                self.deregister();
                return core::task::Poll::Ready(());
            }
        }
        core::task::Poll::Pending
    }
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use core::pin::pin;
    use core::task::{Context, Poll, Waker};

    use super::CancellationToken;

    #[test]
    fn wait_is_ready_when_already_cancelled() {
        let token = CancellationToken::new();
        token.cancel();
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut wait = pin!(token.wait());
        assert!(matches!(wait.as_mut().poll(&mut cx), Poll::Ready(())));
    }

    #[test]
    fn wait_wakes_on_cancel_and_child_observes_parent() {
        let parent = CancellationToken::new();
        let child = parent.child();
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut wait = pin!(child.wait());
        assert!(matches!(wait.as_mut().poll(&mut cx), Poll::Pending));
        parent.cancel();
        assert!(matches!(wait.as_mut().poll(&mut cx), Poll::Ready(())));
    }

    #[test]
    fn dropping_cancel_wait_deregisters_wakers_without_leaking() {
        let parent = CancellationToken::new();
        let child = parent.child();
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        for _ in 0..64 {
            let mut wait = pin!(child.wait());
            assert!(matches!(wait.as_mut().poll(&mut cx), Poll::Pending));
        }
        assert_eq!(parent.waiters.lock().expect("parent waiters").len(), 0);
        assert_eq!(child.waiters.lock().expect("child waiters").len(), 0);
    }
}
