//! Lock port: mutual exclusion for shared stores without forcing a dependency.
//!
//! [`Lock`] and [`LockFactory`] describe the only synchronization contract the
//! stores need (`new`, `lock`, `try_lock`). Hosts use [`StdFactory`] (backed by
//! `std::sync::Mutex`); `no_std` consumers provide their own primitive, for
//! example with their own `spin` import or a hand-rolled `unsafe` cell. Orion
//! never names a lock crate in `[dependencies]`, so no consumer is forced to
//! compile code it did not choose.
//!
//! Consumer guide (copy into the binary crate, adapting the version pin):
//!
//! ```toml
//! [dependencies]
//! orion-data = { version = "0.2", default-features = false, features = ["alloc"] }
//! spin = "=0.12.3" # consumer-chosen primitive, pinned and audited by the consumer
//! ```
//!
//! ```
//! use orion_data::lock::{Lock, LockFactory, PoisonError};
//! use core::ops::{Deref, DerefMut};
//!
//! /// Consumer-owned spinlock adapter (15 lines, audited by the consumer crate).
//! pub struct SpinLock<T> {
//!     inner: spin::mutex::SpinMutex<T>,
//! }
//!
//! /// Guard adapter preserving [`Lock`] semantics over `spin` guards.
//! pub struct SpinGuard<'a, T> {
//!     inner: Option<spin::mutex::SpinMutexGuard<'a, T>>,
//! }
//!
//! impl<T> Deref for SpinGuard<'_, T> {
//!     type Target = T;
//!
//!     fn deref(&self) -> &Self::Target {
//!         self.inner.as_deref().expect("guard holds the lock")
//!     }
//! }
//!
//! impl<T> DerefMut for SpinGuard<'_, T> {
//!     fn deref_mut(&mut self) -> &mut Self::Target {
//!         self.inner.as_deref_mut().expect("guard holds the lock")
//!     }
//! }
//!
//! impl<T> Lock<T> for SpinLock<T> {
//!     type Guard<'a> = SpinGuard<'a, T> where Self: 'a;
//!
//!     fn new(value: T) -> Self {
//!         Self {
//!             inner: spin::mutex::SpinMutex::new(value),
//!         }
//!     }
//!
//!     fn lock(&self) -> Result<Self::Guard<'_>, PoisonError> {
//!         Ok(SpinGuard {
//!             inner: Some(self.inner.lock()),
//!         })
//!     }
//!
//!     fn try_lock(&self) -> Option<Self::Guard<'_>> {
//!         self.inner.try_lock().map(|guard| SpinGuard {
//!             inner: Some(guard),
//!         })
//!     }
//! }
//!
//! /// Consumer-owned factory handed to the generic stores.
//! pub struct SpinFactory;
//!
//! impl LockFactory for SpinFactory {
//!     type Lock<T> = SpinLock<T>;
//! }
//!
//! let lock = SpinLock::new(1_u32);
//! assert!(lock.try_lock().is_some());
//! ```
//!
//! NOTE: the `expect` calls above cannot fail: the guard is only constructed
//! as `Some` and exposes no path that empties it.

use core::fmt;
use core::ops::DerefMut;

/// Unreachable lock error, present for API parity with `std::sync::Mutex`.
///
/// `spin`-style primitives never poison, but [`Lock::lock`] returns `Result`
/// so call sites stay identical across every implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoisonError;

impl fmt::Display for PoisonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("lock poisoned")
    }
}

/// Mutual-exclusion primitive port shared by every store.
///
/// Implementations must provide exclusive access with `Result`-shaped
/// poisoning errors. The guard borrows the lock, releasing on drop.
pub trait Lock<T> {
    /// Guard releasing the lock on drop.
    type Guard<'a>: DerefMut<Target = T> where Self: 'a;
    /// Creates an unlocked lock wrapping `value`.
    fn new(value: T) -> Self;
    /// Blocks until the lock is acquired.
    ///
    /// # Errors
    ///
    /// Returns [`PoisonError`] when a previous holder failed while holding it.
    fn lock(&self) -> Result<Self::Guard<'_>, PoisonError>;
    /// Tries to acquire the lock without blocking.
    fn try_lock(&self) -> Option<Self::Guard<'_>>;
}

/// Factory producing one [`Lock`] implementation for every store.
///
/// Stores are generic over this factory so `no_std` consumers inject their
/// own primitive while hosts keep using [`StdFactory`].
pub trait LockFactory {
    /// Concrete lock used for every shared map in the stores.
    type Lock<T>: Lock<T>;
}

/// Host factory backed by `std::sync::Mutex`.
#[cfg(feature = "std")]
#[derive(Debug, Clone, Copy, Default)]
pub struct StdFactory;

#[cfg(feature = "std")]
impl LockFactory for StdFactory {
    type Lock<T> = std::sync::Mutex<T>;
}

#[cfg(feature = "std")]
impl<T> Lock<T> for std::sync::Mutex<T> {
    type Guard<'a> = std::sync::MutexGuard<'a, T> where Self: 'a;

    fn new(value: T) -> Self {
        std::sync::Mutex::new(value)
    }

    fn lock(&self) -> Result<Self::Guard<'_>, PoisonError> {
        std::sync::Mutex::lock(self).map_err(|_poison| PoisonError)
    }

    fn try_lock(&self) -> Option<Self::Guard<'_>> {
        std::sync::Mutex::try_lock(self).ok()
    }
}

#[cfg(all(test, not(feature = "std")))]
mod tests {
    use super::{Lock, LockFactory};
    use core::ops::{Deref, DerefMut};

    struct TestSpinLock<T> {
        inner: spin::mutex::SpinMutex<T>,
    }

    struct TestSpinGuard<'a, T> {
        inner: Option<spin::mutex::SpinMutexGuard<'a, T>>,
    }

    impl<T> Deref for TestSpinGuard<'_, T> {
        type Target = T;

        fn deref(&self) -> &Self::Target {
            self.inner.as_deref().expect("test guard holds the lock")
        }
    }

    impl<T> DerefMut for TestSpinGuard<'_, T> {
        fn deref_mut(&mut self) -> &mut Self::Target {
            self.inner
                .as_deref_mut()
                .expect("test guard holds the lock")
        }
    }

    impl<T> Lock<T> for TestSpinLock<T> {
        type Guard<'a> = TestSpinGuard<'a, T> where Self: 'a;

        fn new(value: T) -> Self {
            Self {
                inner: spin::mutex::SpinMutex::new(value),
            }
        }

        fn lock(&self) -> Result<Self::Guard<'_>, super::PoisonError> {
            Ok(TestSpinGuard {
                inner: Some(self.inner.lock()),
            })
        }

        fn try_lock(&self) -> Option<Self::Guard<'_>> {
            self.inner.try_lock().map(|guard| TestSpinGuard {
                inner: Some(guard),
            })
        }
    }

    struct TestSpinFactory;

    impl LockFactory for TestSpinFactory {
        type Lock<T> = TestSpinLock<T>;
    }

    fn build<F: LockFactory>() -> F::Lock<u32> {
        F::Lock::new(1_u32)
    }

    #[test]
    fn external_spin_lock_implements_the_port() {
        let lock = build::<TestSpinFactory>();
        let guard = lock.try_lock().expect("first acquire");
        assert!(lock.try_lock().is_none());
        drop(guard);
        let mut guard = lock.lock().expect("lock after release");
        *guard = 2_u32;
        assert_eq!(*guard, 2_u32);
    }
}
