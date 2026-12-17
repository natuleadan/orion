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
    Closed,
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
    closed: bool,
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

fn closed() -> DomainError {
    DomainError::new(ErrorKind::Unavailable, "SEMAPHORE_CLOSED", "semaphore closed")
}

impl BoundedSemaphore {
    /// Creates a semaphore allowing at most `max_permits` holders (`0` blocks forever until cancelled).
    #[must_use]
    pub fn new(max_permits: usize) -> Self {
        Self {
            inner: Arc::new(SemInner {
                max_permits,
                state: Mutex::new(SemState { free: max_permits, queue: VecDeque::new(), closed: false }),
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
        if state.closed {
            return None;
        }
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
    /// waiting (or was already cancelled), or `SEMAPHORE_CLOSED`
    /// ([`ErrorKind::Unavailable`]) when the semaphore is closed.
    pub fn acquire(&self, token: &CancellationToken) -> Result<SemaphorePermit, DomainError> {
        let waiter = {
            let mut state = lock(&self.inner.state);
            if state.closed {
                return Err(closed());
            }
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
                WaiterState::Closed => return Err(closed()),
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
                if matches!(*status, WaiterState::Closed) {
                    return Err(closed());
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

    /// Closes the semaphore, waking every queued waiter with `SEMAPHORE_CLOSED`.
    ///
    /// Later `try_acquire`/`acquire` calls fail; permits already granted may
    /// still be released normally. Closing twice is a no-op.
    ///
    /// # Examples
    ///
    /// ```
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use orion_runtime::BoundedSemaphore;
    /// let semaphore = BoundedSemaphore::new(1);
    /// semaphore.close();
    /// assert!(semaphore.is_closed(), "close flags the semaphore");
    /// assert!(semaphore.try_acquire().is_none(), "closed rejects new permits");
    /// # Ok(())
    /// # }
    /// ```
    pub fn close(&self) {
        let drained: Vec<Arc<Waiter>> = {
            let mut state = lock(&self.inner.state);
            state.closed = true;
            state.queue.drain(..).collect()
        };
        for waiter in drained {
            let mut status = lock(&waiter.state);
            if matches!(*status, WaiterState::Pending) {
                *status = WaiterState::Closed;
            }
            drop(status);
            waiter.ready.notify_all();
        }
    }

    /// Returns whether the semaphore has been closed.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_runtime::BoundedSemaphore;
    /// let semaphore = BoundedSemaphore::new(2);
    /// assert!(!semaphore.is_closed(), "fresh semaphore is open");
    /// semaphore.close();
    /// assert!(semaphore.is_closed(), "closed semaphore reports it");
    /// ```
    #[must_use]
    pub fn is_closed(&self) -> bool {
        lock(&self.inner.state).closed
    }
}

impl SemInner {
    fn release_slot(&self) {
        let mut state = lock(&self.state);
        if state.closed {
            state.free = (state.free + 1).min(self.max_permits);
            return;
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::thread;
    use std::time::Instant;

    #[test]
    fn close_wakes_waiters_and_rejects_new_acquires() {
        let semaphore = BoundedSemaphore::new(1);
        let held = semaphore.try_acquire().expect("first permit");
        let token = CancellationToken::new();
        let waiter_sem = semaphore.clone();
        let waiter_token = token.clone();
        let (tx, rx) = mpsc::channel();
        let waiter = thread::spawn(move || {
            let outcome = waiter_sem.acquire(&waiter_token).map(|_| ()).map_err(|err| err.code().to_owned());
            let _ = tx.send(outcome);
        });
        let deadline = Instant::now() + Duration::from_secs(2);
        while semaphore.queued_waiters() != 1 {
            if Instant::now() >= deadline {
                token.cancel();
                let _ = waiter.join();
                panic!("waiter did not queue in time");
            }
            thread::sleep(Duration::from_millis(1));
        }
        semaphore.close();
        assert!(semaphore.is_closed(), "close flags the semaphore");
        let outcome = match rx.recv_timeout(Duration::from_secs(2)) {
            Ok(outcome) => outcome,
            Err(error) => {
                token.cancel();
                let _ = waiter.join();
                panic!("waiter did not wake after close: {error}");
            }
        };
        assert_eq!(outcome, Err(String::from("SEMAPHORE_CLOSED")), "waiter observes closed error");
        waiter.join().expect("waiter thread");
        assert!(semaphore.try_acquire().is_none(), "closed rejects try_acquire");
        let after = semaphore.acquire(&CancellationToken::new()).expect_err("closed rejects acquire");
        assert_eq!(after.code(), "SEMAPHORE_CLOSED", "closed error code");
        held.release();
        assert!(semaphore.try_acquire().is_none(), "closed stays rejecting after release");
    }
}
