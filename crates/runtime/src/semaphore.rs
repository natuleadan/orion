//! Bounded semaphore with a cancellable blocking acquire and RAII permits.
//!
//! The non-blocking sibling is `Bulkhead` in `orion-resilience`; this type
//! adds the blocking form: waiters queue FIFO, a cancelled waiter leaves
//! the queue without consuming a slot, and permits return their slot on
//! drop so an over-release is unrepresentable through the owned handle.

use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use orion_contracts::{CancellationToken, DomainError, ErrorKind};

/// Poll interval while a waiter rechecks its cancellation token. The
/// condvar itself wakes immediately on grant; this only bounds how long a
/// cancellation can go unnoticed.
const CANCEL_POLL: Duration = Duration::from_millis(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WaiterState {
    Pending,
    Granted,
    Cancelled,
}

#[derive(Debug)]
struct Waiter {
    state: Mutex<WaiterState>,
    ready: Condvar,
}

#[derive(Debug)]
struct SemState {
    free: usize,
    queue: VecDeque<Arc<Waiter>>,
}

#[derive(Debug)]
struct SemInner {
    max_permits: usize,
    state: Mutex<SemState>,
}

/// Counting semaphore with FIFO waiters and RAII permits.
#[derive(Debug, Clone)]
pub struct BoundedSemaphore {
    inner: Arc<SemInner>,
}

/// Owned slot handed out by [`BoundedSemaphore`]; returns the slot on drop.
#[derive(Debug)]
pub struct SemaphorePermit {
    inner: Arc<SemInner>,
    released: bool,
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    // Locked sections contain only infallible moves; recover the poisoned
    // guard instead of cascading a panic through unrelated waiters.
    mutex.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn cancelled() -> DomainError {
    DomainError::new(ErrorKind::Cancelled, "SEMAPHORE_CANCELLED", "semaphore acquire cancelled")
}

impl BoundedSemaphore {
    /// Creates a semaphore allowing at most `max_permits` holders (`0` blocks forever until cancelled).
    #[must_use]
    pub fn new(max_permits: usize) -> Self {
        Self {
            inner: Arc::new(SemInner {
                max_permits,
                state: Mutex::new(SemState { free: max_permits, queue: VecDeque::new() }),
            }),
        }
    }

    /// Returns the maximum number of simultaneous permits.
    #[must_use]
    pub fn max_permits(&self) -> usize {
        self.inner.max_permits
    }

    /// Returns currently free (unreserved) permits.
    #[must_use]
    pub fn available_permits(&self) -> usize {
        lock(&self.inner.state).free
    }

    /// Returns the number of waiters currently queued.
    #[must_use]
    pub fn queued_waiters(&self) -> usize {
        lock(&self.inner.state).queue.len()
    }

    /// Acquires a permit without blocking.
    #[must_use]
    pub fn try_acquire(&self) -> Option<SemaphorePermit> {
        let mut state = lock(&self.inner.state);
        if state.queue.is_empty() && state.free > 0 {
            state.free -= 1;
            Some(SemaphorePermit { inner: Arc::clone(&self.inner), released: false })
        } else {
            None
        }
    }

    /// Acquires a permit, blocking FIFO until a slot frees or `token` cancels.
    ///
    /// Linearization: if a grant and a cancellation race, whichever the
    /// waiter lock observes first wins; a grant that loses to cancellation
    /// is handed back to the queue, so no slot is ever leaked.
    ///
    /// # Errors
    /// Returns [`ErrorKind::Cancelled`] when `token` is cancelled while
    /// waiting (or was already cancelled).
    pub fn acquire(&self, token: &CancellationToken) -> Result<SemaphorePermit, DomainError> {
        let waiter = {
            let mut state = lock(&self.inner.state);
            if token.is_cancelled() {
                return Err(cancelled());
            }
            if state.queue.is_empty() && state.free > 0 {
                state.free -= 1;
                return Ok(SemaphorePermit { inner: Arc::clone(&self.inner), released: false });
            }
            let waiter = Arc::new(Waiter { state: Mutex::new(WaiterState::Pending), ready: Condvar::new() });
            state.queue.push_back(Arc::clone(&waiter));
            waiter
        };
        loop {
            let mut status = lock(&waiter.state);
            match *status {
                WaiterState::Granted => {
                    return Ok(SemaphorePermit { inner: Arc::clone(&self.inner), released: false });
                }
                WaiterState::Cancelled => return Err(cancelled()),
                WaiterState::Pending => {}
            }
            if token.is_cancelled() {
                // Drop the waiter lock first: release_slot takes state ->
                // waiter locks, so this path must never hold waiter -> state.
                drop(status);
                {
                    let mut state = lock(&self.inner.state);
                    state.queue.retain(|queued| !Arc::ptr_eq(queued, &waiter));
                }
                let mut status = lock(&waiter.state);
                if matches!(*status, WaiterState::Granted) {
                    // The release won the race: hand the slot back.
                    drop(status);
                    self.inner.release_slot();
                    return Err(cancelled());
                }
                *status = WaiterState::Cancelled;
                return Err(cancelled());
            }
            status = match waiter.ready.wait_timeout(status, CANCEL_POLL) {
                Ok((guard, _timeout)) => guard,
                Err(poisoned) => poisoned.into_inner().0,
            };
            if matches!(*status, WaiterState::Granted) {
                return Ok(SemaphorePermit { inner: Arc::clone(&self.inner), released: false });
            }
        }
    }
}

impl SemInner {
    fn release_slot(&self) {
        let mut state = lock(&self.state);
        // Discard non-pending queue heads (cancelled concurrently) until a
        // live waiter takes the slot; only then may the free counter grow.
        // This keeps the invariant `free > 0 => queue empty` that the
        // fast paths in `try_acquire`/`acquire` rely on.
        loop {
            let Some(waiter) = state.queue.pop_front() else {
                state.free = (state.free + 1).min(self.max_permits);
                return;
            };
            let mut status = lock(&waiter.state);
            if matches!(*status, WaiterState::Pending) {
                *status = WaiterState::Granted;
                drop(status);
                waiter.ready.notify_one();
                return;
            }
        }
    }
}

impl SemaphorePermit {
    /// Returns the slot explicitly, consuming the permit.
    pub fn release(mut self) {
        self.released = true;
        self.inner.release_slot();
    }
}

impl Drop for SemaphorePermit {
    fn drop(&mut self) {
        if !self.released {
            self.released = true;
            self.inner.release_slot();
        }
    }
}
