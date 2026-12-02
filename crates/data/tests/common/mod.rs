//! Shared consumer-side lock adapter for integration tests.
//!
//! Mirrors the consumer guide in `orion_data::lock`: the test suite plays the
//! role of the downstream crate, injecting its own `spin`-backed primitive so
//! the library itself never names a lock dependency.

use core::ops::{Deref, DerefMut};

use orion_data::lock::{Lock, LockFactory, PoisonError};

/// Test-owned spinlock proving an external crate implements the port.
#[derive(Debug)]
pub(crate) struct SpinLock<T> {
    inner: spin::mutex::SpinMutex<T>,
}

/// Guard adapter preserving [`Lock`] semantics over `spin` guards.
#[derive(Debug)]
pub(crate) struct SpinGuard<'a, T> {
    inner: Option<spin::mutex::SpinMutexGuard<'a, T>>,
}

impl<T> Deref for SpinGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        self.inner.as_deref().expect("test guard holds the lock")
    }
}

impl<T> DerefMut for SpinGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.inner
            .as_deref_mut()
            .expect("test guard holds the lock")
    }
}

impl<T> Lock<T> for SpinLock<T> {
    type Guard<'a> = SpinGuard<'a, T> where Self: 'a;

    fn new(value: T) -> Self {
        Self {
            inner: spin::mutex::SpinMutex::new(value),
        }
    }

    fn lock(&self) -> Result<Self::Guard<'_>, PoisonError> {
        Ok(SpinGuard {
            inner: Some(self.inner.lock()),
        })
    }

    fn try_lock(&self) -> Option<Self::Guard<'_>> {
        self.inner.try_lock().map(|guard| SpinGuard {
            inner: Some(guard),
        })
    }
}

/// Test-owned factory handed to the generic stores.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct SpinFactory;

impl LockFactory for SpinFactory {
    type Lock<T> = SpinLock<T>;
}
