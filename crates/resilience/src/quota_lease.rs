//! RAII in-flight quota lease with automatic release on drop or unwind.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicUsize, Ordering};

use crate::ResilienceError;

/// Cache-line padded atomic counter preventing false sharing across cores.
#[repr(align(128))]
#[derive(Debug)]
struct PaddedAtomicUsize(AtomicUsize);

/// Shared lock-free concurrency quota issuing RAII [`QuotaLease`] permits.
///
/// Permits are released automatically when the [`QuotaLease`] is dropped,
/// including across early returns and stack unwinding, so callers cannot leak
/// quota capacity.
#[derive(Debug, Clone)]
pub struct ConcurrentQuota {
    limit: usize,
    in_flight: Arc<PaddedAtomicUsize>,
}

impl ConcurrentQuota {
    /// Creates a quota allowing up to `limit` simultaneous units in flight.
    #[must_use]
    pub fn new(limit: usize) -> Self {
        Self {
            limit,
            in_flight: Arc::new(PaddedAtomicUsize(AtomicUsize::new(0))),
        }
    }

    /// Configured maximum units allowed in flight.
    #[must_use]
    pub const fn limit(&self) -> usize {
        self.limit
    }

    /// Current units held across all live [`QuotaLease`] guards.
    #[must_use]
    pub fn in_flight(&self) -> usize {
        self.in_flight.0.load(Ordering::Acquire)
    }

    /// Remaining units available for immediate acquisition.
    #[must_use]
    pub fn available(&self) -> usize {
        self.limit.saturating_sub(self.in_flight())
    }

    /// Acquires `units` from the quota, returning an RAII [`QuotaLease`].
    ///
    /// # Errors
    ///
    /// Returns [`ResilienceError::RateLimited`] when `units` exceeds available
    /// capacity or when `units == 0` and `limit == 0`.
    pub fn try_acquire(&self, units: usize) -> Result<QuotaLease, ResilienceError> {
        if units == 0 {
            return if self.limit == 0 {
                Err(ResilienceError::RateLimited)
            } else {
                Ok(QuotaLease {
                    in_flight: Arc::clone(&self.in_flight),
                    units: 0,
                })
            };
        }
        let mut current = self.in_flight.0.load(Ordering::Acquire);
        loop {
            let Some(next) = current.checked_add(units) else {
                return Err(ResilienceError::RateLimited);
            };
            if next > self.limit {
                return Err(ResilienceError::RateLimited);
            }
            match self.in_flight.0.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Ok(QuotaLease {
                        in_flight: Arc::clone(&self.in_flight),
                        units,
                    });
                }
                Err(observed) => current = observed,
            }
        }
    }
}

/// RAII permit representing reserved capacity in a [`ConcurrentQuota`].
#[derive(Debug)]
pub struct QuotaLease {
    in_flight: Arc<PaddedAtomicUsize>,
    units: usize,
}

impl QuotaLease {
    /// Number of quota units held by this lease.
    #[must_use]
    pub const fn units(&self) -> usize {
        self.units
    }
}

impl Drop for QuotaLease {
    fn drop(&mut self) {
        if self.units > 0 {
            self.in_flight.0.fetch_sub(self.units, Ordering::Release);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ConcurrentQuota;
    use crate::ResilienceError;

    #[test]
    fn quota_lease_enforces_limit_and_releases_on_drop() {
        let quota = ConcurrentQuota::new(3);
        let a = quota.try_acquire(2).expect("first lease");
        assert_eq!(a.units(), 2);
        assert_eq!(quota.in_flight(), 2);
        assert_eq!(quota.available(), 1);
        assert_eq!(quota.try_acquire(2).unwrap_err(), ResilienceError::RateLimited);

        let b = quota.try_acquire(1).expect("second lease fills cap");
        assert_eq!(quota.available(), 0);
        drop(a);
        assert_eq!(quota.in_flight(), 1);
        assert_eq!(quota.available(), 2);
        drop(b);
        assert_eq!(quota.in_flight(), 0);
    }

    #[cfg(feature = "std")]
    #[test]
    fn quota_lease_releases_on_panic_unwind() {
        let quota = ConcurrentQuota::new(1);
        let cloned = quota.clone();
        let outcome = std::panic::catch_unwind(move || {
            let _lease = cloned.try_acquire(1).expect("acquire before panic");
            assert_eq!(cloned.in_flight(), 1);
            panic!("simulated handler failure");
        });
        assert!(outcome.is_err());
        assert_eq!(quota.in_flight(), 0, "drop during unwind must release quota");
        assert!(quota.try_acquire(1).is_ok());
    }
}
