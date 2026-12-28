//! Generic connection pool over consumer-supplied sessions.
//!
//! The pool owns the mechanics Orion can standardize — a bounded
//! number of sessions, reuse of returned sessions, and a health
//! snapshot in the shared [`PoolHealth`] shape — while the consumer
//! supplies what Orion must never marry: the session factory and
//! the driver behind each session (a cloned driver pool handle, a
//! ready connection handle, and so on). Acquisition is
//! non-blocking and synchronous by design: waiting belongs in the
//! caller's async composition (retry with a timer port), never in a
//! store lock. Session return happens in `Drop`, which never blocks
//! beyond the store lock itself and never panics. Sessions are
//! always returned as-is: validation or eviction of a broken
//! session is the wrapping consumer's responsibility, not the
//! pool's. The pool directly implements the async `HealthProbe`
//! port over `health_snapshot`. Validation or eviction of a broken
//! session remains the wrapping consumer's responsibility: the
//! generic session type carries no validity probe.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::ops::{Deref, DerefMut};

use orion_contracts::{
    BoxFuture, DomainError, ErrorKind, HealthProbe, MonotonicClockPort, PoolHealth, PoolHealthState,
};

use crate::lock::{Lock, LockFactory};

#[path = "pool_wait.rs"]
mod pool_wait;
pub use pool_wait::{PoolWait, SpinWait};

/// Utilization percentage at or above which the pool reports degraded.
///
/// Seventy percent leaves headroom for bursts before saturation.
pub const DEGRADED_UTILIZATION_PCT: u8 = 70;

/// Consumer-supplied factory creating one session on demand.
///
/// Blanket-implemented for closures, so most consumers pass a
/// closure capturing their driver configuration. Contract:
///
/// - Creation is **infallible**: return a ready session (for example
///   a cloned driver pool handle). Opening fallible connections
///   happens outside, before pooling, or surfaces at query time
///   through the session itself — never by panicking here.
/// - The factory runs under the pool lock: it must stay cheap,
///   never block beyond cloning a handle, never re-enter this pool
///   (acquire, health, or drop a permit of the same pool), and
///   never panic. A panic poisons the pool lock permanently, after
///   which every acquisition fails with an internal error.
pub trait SessionFactory<T> {
    /// Creates one new session.
    fn create(&mut self) -> T;
}

impl<T, F> SessionFactory<T> for F
where
    F: FnMut() -> T,
{
    fn create(&mut self) -> T {
        self()
    }
}

fn pool_poisoned() -> DomainError {
    DomainError::new(ErrorKind::Internal, "ORION_DATA_POOL_POISONED", "session pool lock poisoned")
}

fn registry_poisoned() -> DomainError {
    DomainError::new(
        ErrorKind::Internal,
        "ORION_DATA_POOL_REGISTRY_POISONED",
        "session pool registry lock poisoned",
    )
}

struct PoolState<T, F> {
    idle: Vec<T>,
    in_use: usize,
    factory: F,
}

struct PoolInner<T, F, L: LockFactory> {
    max_sessions: usize,
    degraded_utilization_pct: u8,
    state: L::Lock<PoolState<T, F>>,
}

/// Bounded pool of consumer-created sessions.
///
/// The factory is consumer code: it may clone a driver pool handle
/// or hand out an existing session (opening fallible connections
/// happens outside the pool; see [`SessionFactory`]). Handles are
/// cheap to clone and share one pool; the pool is `Sync` when the
/// session and factory types are `Send`, because the factory only
/// runs under the pool lock.
///
/// # Examples
///
/// ```
/// use core::ops::{Deref, DerefMut};
/// use orion_data::lock::{Lock, LockFactory, PoisonError};
/// use orion_data::pool::SessionPool;
///
/// struct SpinLock<T> {
///     inner: spin::mutex::SpinMutex<T>,
/// }
/// struct SpinGuard<'a, T> {
///     inner: Option<spin::mutex::SpinMutexGuard<'a, T>>,
/// }
/// impl<T> Deref for SpinGuard<'_, T> {
///     type Target = T;
///     fn deref(&self) -> &Self::Target {
///         self.inner.as_deref().expect("guard holds the lock")
///     }
/// }
/// impl<T> DerefMut for SpinGuard<'_, T> {
///     fn deref_mut(&mut self) -> &mut Self::Target {
///         self.inner.as_deref_mut().expect("guard holds the lock")
///     }
/// }
/// impl<T> Lock<T> for SpinLock<T> {
///     type Guard<'a> = SpinGuard<'a, T> where Self: 'a;
///     fn new(value: T) -> Self {
///         Self { inner: spin::mutex::SpinMutex::new(value) }
///     }
///     fn lock(&self) -> Result<Self::Guard<'_>, PoisonError> {
///         Ok(SpinGuard { inner: Some(self.inner.lock()) })
///     }
///     fn try_lock(&self) -> Option<Self::Guard<'_>> {
///         self.inner.try_lock().map(|guard| SpinGuard { inner: Some(guard) })
///     }
/// }
/// struct SpinFactory;
/// impl LockFactory for SpinFactory {
///     type Lock<T> = SpinLock<T>;
/// }
///
/// let pool: SessionPool<u32, _, SpinFactory> = SessionPool::new(2, || 7_u32);
/// let permit = pool.try_acquire().expect("pool lock").expect("session available");
/// assert_eq!(*permit, 7);
/// ```
pub struct SessionPool<T, F, L: LockFactory> {
    inner: Arc<PoolInner<T, F, L>>,
}

impl<T, F, L: LockFactory> Clone for SessionPool<T, F, L> {
    fn clone(&self) -> Self {
        Self { inner: Arc::clone(&self.inner) }
    }
}

impl<T, F, L: LockFactory> fmt::Debug for SessionPool<T, F, L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionPool").finish_non_exhaustive()
    }
}

impl<T, F, L> SessionPool<T, F, L>
where
    F: SessionFactory<T>,
    L: LockFactory,
{
    /// Creates an empty pool allowing at most `max_sessions` live sessions.
    ///
    /// A zero maximum denies every acquisition. The factory is called
    /// lazily, only when no idle session can be reused; it runs under
    /// the pool lock, so it must stay cheap and non-reentrant (for
    /// example, cloning a driver pool handle rather than connecting).
    #[must_use]
    pub fn new(max_sessions: usize, factory: F) -> Self {
        Self {
            inner: Arc::new(PoolInner {
                max_sessions,
                degraded_utilization_pct: DEGRADED_UTILIZATION_PCT,
                state: L::Lock::new(PoolState { idle: Vec::new(), in_use: 0, factory }),
            }),
        }
    }

    /// Creates a pool with a caller-chosen degraded-utilization threshold (percent).
    #[must_use]
    pub fn new_with_degraded_utilization_pct(max_sessions: usize, factory: F, degraded_utilization_pct: u8) -> Self {
        Self {
            inner: Arc::new(PoolInner {
                max_sessions,
                degraded_utilization_pct,
                state: L::Lock::new(PoolState { idle: Vec::new(), in_use: 0, factory }),
            }),
        }
    }

    /// Takes a session without blocking.
    ///
    /// Returns `Ok(None)` when every allowed session is in use, and
    /// `Err` only when the pool lock itself is poisoned. The caller
    /// decides how to wait (timer port, retry policy, or refusal).
    ///
    /// # Errors
    ///
    /// Returns an internal [`DomainError`] when the pool lock is poisoned.
    ///
    /// # Panics
    ///
    /// Panics if the session factory panics; the unwinding poisons
    /// the pool lock, after which every acquisition returns the
    /// internal locked error above. Factories must never panic (see
    /// [`SessionFactory`]).
    pub fn try_acquire(&self) -> Result<Option<PoolPermit<T, F, L>>, DomainError> {
        let mut guard = self.inner.state.lock().map_err(|_poison| pool_poisoned())?;
        if let Some(item) = guard.idle.pop() {
            guard.in_use = guard.in_use.saturating_add(1);
            return Ok(Some(PoolPermit { pool: Arc::clone(&self.inner), item: Some(item) }));
        }
        if guard.in_use >= self.inner.max_sessions {
            return Ok(None);
        }
        let item = guard.factory.create();
        guard.in_use = guard.in_use.saturating_add(1);
        Ok(Some(PoolPermit { pool: Arc::clone(&self.inner), item: Some(item) }))
    }

    /// Acquires a session with a bounded number of attempts.
    ///
    /// Attempt-count helper for request paths that need a typed failure; it
    /// is not a wall-clock deadline. Prefer [`Self::try_acquire_with_deadline`]
    /// with an injected monotonic clock for time-bounded acquisition.
    /// `max_attempts` of zero means a single attempt.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Timeout`] (`POOL_ACQUIRE_TIMEOUT`) when
    /// `max_attempts` attempts all find the pool exhausted, or the
    /// internal locked error when the pool lock is poisoned.
    pub fn try_acquire_bounded(
        &self,
        max_attempts: u32,
    ) -> Result<Option<PoolPermit<T, F, L>>, DomainError> {
        let attempts = max_attempts.max(1);
        let mut spin = SpinWait;
        for attempt in 0..attempts {
            if let Some(permit) = self.try_acquire()? {
                return Ok(Some(permit));
            }
            if attempt + 1 < attempts {
                spin.wait();
            }
        }
        Err(DomainError::new(
            ErrorKind::Timeout,
            "POOL_ACQUIRE_TIMEOUT",
            "timed out acquiring a session from the pool",
        ))
    }

    /// Acquires a session until `deadline_ms` on the injected monotonic clock.
    ///
    /// Each retry checks the clock first and then performs one injected
    /// [`PoolWait`] step, so embedded targets can use a cooperative step and
    /// host targets can yield or block without burning a core in a pure spin.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Timeout`] (`POOL_ACQUIRE_TIMEOUT`) when the
    /// deadline passes while the pool stays exhausted, or the internal locked
    /// error when the pool lock is poisoned.
    pub fn try_acquire_with_deadline(
        &self,
        deadline_ms: u64,
        clock: &dyn MonotonicClockPort,
        wait: &mut dyn PoolWait,
    ) -> Result<Option<PoolPermit<T, F, L>>, DomainError> {
        loop {
            if let Some(permit) = self.try_acquire()? {
                return Ok(Some(permit));
            }
            if clock.now_ms() >= deadline_ms {
                return Err(DomainError::new(
                    ErrorKind::Timeout,
                    "POOL_ACQUIRE_TIMEOUT",
                    "timed out acquiring a session from the pool",
                ));
            }
            wait.wait();
        }
    }

    /// Returns how many sessions are currently idle.
    ///
    /// # Errors
    ///
    /// Returns an internal [`DomainError`] when the pool lock is poisoned.
    pub fn idle_count(&self) -> Result<usize, DomainError> {
        let guard = self.inner.state.lock().map_err(|_poison| pool_poisoned())?;
        Ok(guard.idle.len())
    }

    /// Returns how many sessions are currently in use.
    ///
    /// # Errors
    ///
    /// Returns an internal [`DomainError`] when the pool lock is poisoned.
    pub fn in_use_count(&self) -> Result<usize, DomainError> {
        let guard = self.inner.state.lock().map_err(|_poison| pool_poisoned())?;
        Ok(guard.in_use)
    }

    /// Returns the configured session cap.
    #[must_use]
    pub fn max_sessions(&self) -> usize {
        self.inner.max_sessions
    }

    /// Returns the current health snapshot for [`PoolHealth`] reporting.
    ///
    /// A zero-cap pool always reports saturated at 100% utilization,
    /// because it rejects every acquisition permanently.
    ///
    /// # Errors
    ///
    /// Returns an internal [`DomainError`] when the pool lock is poisoned.
    pub fn health_snapshot(&self) -> Result<PoolHealth, DomainError> {
        let guard = self.inner.state.lock().map_err(|_poison| pool_poisoned())?;
        let max = self.inner.max_sessions;
        let utilization_pct = if max == 0 {
            100
        } else {
            let in_use_128 = u128::try_from(guard.in_use).unwrap_or(u128::MAX);
            let max_128 = u128::try_from(max).unwrap_or(u128::MAX);
            u8::try_from((in_use_128 * 100) / max_128).unwrap_or(100)
        };
        let state = if max == 0 || guard.in_use >= max {
            PoolHealthState::Saturated
        } else if utilization_pct >= self.inner.degraded_utilization_pct {
            PoolHealthState::Degraded
        } else {
            PoolHealthState::Healthy
        };
        Ok(PoolHealth { state, utilization_pct })
    }
}

impl<T: Send, F: SessionFactory<T> + Send, L: LockFactory> HealthProbe
    for SessionPool<T, F, L>
where
    L::Lock<PoolState<T, F>>: Send + Sync,
{
    fn health(&self) -> BoxFuture<'_, Result<PoolHealth, DomainError>> {
        Box::pin(async move { self.health_snapshot() })
    }
}

/// Host alias for [`SessionPool`] over the std mutex factory.
#[cfg(feature = "std")]
pub type StdSessionPool<T, F> = SessionPool<T, F, crate::lock::StdFactory>;

/// A checked-out session; returning it to the pool happens on drop.
pub struct PoolPermit<T, F, L: LockFactory> {
    pool: Arc<PoolInner<T, F, L>>,
    item: Option<T>,
}

/// Host alias for [`PoolPermit`] over the std mutex factory.
#[cfg(feature = "std")]
pub type StdPoolPermit<T, F> = PoolPermit<T, F, crate::lock::StdFactory>;

impl<T, F, L: LockFactory> fmt::Debug for PoolPermit<T, F, L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PoolPermit").finish_non_exhaustive()
    }
}

// The item is only taken in `Drop`, which runs after any dereference
// use, and no safe path empties it, so these expects cannot fire.
impl<T, F, L: LockFactory> Deref for PoolPermit<T, F, L> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        self.item.as_ref().expect("permit always holds its session until drop")
    }
}

impl<T, F, L: LockFactory> DerefMut for PoolPermit<T, F, L> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.item.as_mut().expect("permit always holds its session until drop")
    }
}

impl<T, F, L: LockFactory> PoolPermit<T, F, L> {
    /// Discards the checked-out session without returning it to the idle queue.
    pub fn discard(mut self) {
        let Some(item) = self.item.take() else { return };
        if let Ok(mut guard) = self.pool.state.lock() {
            guard.in_use = guard.in_use.saturating_sub(1);
        }
        drop(item);
    }
}

impl<T, F, L: LockFactory> Drop for PoolPermit<T, F, L> {
    fn drop(&mut self) {
        let Some(item) = self.item.take() else { return };
        if let Ok(mut guard) = self.pool.state.lock() {
            guard.in_use = guard.in_use.saturating_sub(1);
            guard.idle.push(item);
        }
    }
}

type PoolMap<T, F, L> = BTreeMap<String, SessionPool<T, F, L>>;

/// Named registry of pools, keyed by the consumer's database names.
///
/// One registry holds a single session/factory/lock triple; several
/// engines mean several registries, resolved by the consumer at
/// composition time. Composition code registers one pool per logical
/// database name (the same names its entries reference) and resolves
/// them at startup; the registry never creates pools by itself.
pub struct PoolRegistry<T, F, L: LockFactory> {
    pools: Arc<L::Lock<PoolMap<T, F, L>>>,
}

/// Host alias for [`PoolRegistry`] over the std mutex factory.
#[cfg(feature = "std")]
pub type StdPoolRegistry<T, F> = PoolRegistry<T, F, crate::lock::StdFactory>;

impl<T, F, L: LockFactory> fmt::Debug for PoolRegistry<T, F, L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PoolRegistry").finish_non_exhaustive()
    }
}

impl<T, F, L: LockFactory> Clone for PoolRegistry<T, F, L> {
    fn clone(&self) -> Self {
        Self { pools: Arc::clone(&self.pools) }
    }
}

impl<T, F, L: LockFactory> Default for PoolRegistry<T, F, L> {
    fn default() -> Self {
        Self { pools: Arc::new(L::Lock::new(BTreeMap::new())) }
    }
}

impl<T, F, L: LockFactory> PoolRegistry<T, F, L> {
    /// Creates an idle pool with no active sessions.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers `pool` under `name`, returning the replaced pool if any.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] when `name` is empty, or an
    /// internal [`DomainError`] when the registry lock is poisoned.
    pub fn register(
        &self,
        name: &str,
        pool: SessionPool<T, F, L>,
    ) -> Result<Option<SessionPool<T, F, L>>, DomainError> {
        if name.is_empty() {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "ORION_DATA_POOL_NAME_EMPTY",
                "session pool name is empty",
            ));
        }
        let mut guard = self.pools.lock().map_err(|_poison| registry_poisoned())?;
        Ok(guard.insert(String::from(name), pool))
    }

    /// Returns the pool registered under `name`, if any.
    ///
    /// # Errors
    ///
    /// Returns an internal [`DomainError`] when the registry lock is poisoned.
    pub fn get(&self, name: &str) -> Result<Option<SessionPool<T, F, L>>, DomainError> {
        let guard = self.pools.lock().map_err(|_poison| registry_poisoned())?;
        Ok(guard.get(name).cloned())
    }

    /// Returns whether no pool is registered.
    ///
    /// # Errors
    ///
    /// Returns an internal [`DomainError`] when the registry lock is poisoned.
    pub fn is_empty(&self) -> Result<bool, DomainError> {
        let guard = self.pools.lock().map_err(|_poison| registry_poisoned())?;
        Ok(guard.is_empty())
    }
}

