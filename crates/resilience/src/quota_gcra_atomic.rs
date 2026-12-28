//! Lock-free 64-bit atomic GCRA rate limiter (`no_std`, zero allocations).

use core::sync::atomic::{AtomicU64, Ordering};

use crate::quota_gcra::{GcraDecision, GcraPolicy, GcraRejection};

/// Cache-line-aligned lock-free GCRA limiter backed by a single `AtomicU64`.
///
/// Stores `tat_ms + 1` in `tat_plus_one` (`0` means uninitialized) so
/// `now_ms == 0` is handled unambiguously without a separate flag.
#[repr(align(64))]
#[derive(Debug)]
pub struct AtomicGcra {
    policy: GcraPolicy,
    tat_plus_one: AtomicU64,
}

impl AtomicGcra {
    /// Creates a new lock-free GCRA limiter from a validated [`GcraPolicy`].
    #[must_use]
    pub const fn new(policy: GcraPolicy) -> Self {
        Self {
            policy,
            tat_plus_one: AtomicU64::new(0),
        }
    }

    /// Convenience constructor from raw `(interval_ms, burst)`.
    #[must_use]
    pub fn try_from_parts(interval_ms: u64, burst: u32) -> Option<Self> {
        Some(Self::new(GcraPolicy::try_from_parts(interval_ms, burst)?))
    }

    /// Returns the immutable GCRA policy.
    #[must_use]
    pub const fn policy(&self) -> GcraPolicy {
        self.policy
    }

    /// Admits one unit at `now_ms` using a lock-free CAS loop.
    ///
    /// # Errors
    ///
    /// Returns [`GcraRejection`] with the exact `retry_after_ms` when rejected.
    pub fn try_acquire(&self, now_ms: u64) -> Result<(), GcraRejection> {
        self.try_acquire_cost(now_ms, 1)
    }

    /// Admits `cost` units at `now_ms` using a lock-free CAS loop.
    ///
    /// # Errors
    ///
    /// Returns [`GcraRejection`] with the exact `retry_after_ms` when rejected.
    pub fn try_acquire_cost(&self, now_ms: u64, cost: u32) -> Result<(), GcraRejection> {
        if cost == 0 {
            return Ok(());
        }
        let mut current = self.tat_plus_one.load(Ordering::Relaxed);
        loop {
            let stored = current.checked_sub(1);
            match self.policy.decide(stored, now_ms, cost) {
                GcraDecision::Admitted { tat_ms } => {
                    let next = tat_ms.saturating_add(1);
                    match self.tat_plus_one.compare_exchange_weak(
                        current,
                        next,
                        Ordering::AcqRel,
                        Ordering::Relaxed,
                    ) {
                        Ok(_) => return Ok(()),
                        Err(observed) => current = observed,
                    }
                }
                GcraDecision::Rejected { retry_after_ms } => {
                    return Err(GcraRejection::new(retry_after_ms));
                }
            }
        }
    }

    /// Checks how many milliseconds remain before one unit conforms at `now_ms`.
    #[must_use]
    pub fn retry_after_ms(&self, now_ms: u64) -> u64 {
        let stored = self.tat_plus_one.load(Ordering::Acquire).checked_sub(1);
        match self.policy.decide(stored, now_ms, 1) {
            GcraDecision::Admitted { .. } => 0,
            GcraDecision::Rejected { retry_after_ms } => retry_after_ms,
        }
    }

    /// Resets the stored TAT back to uninitialized.
    pub fn reset(&self) {
        self.tat_plus_one.store(0, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::AtomicGcra;

    #[test]
    fn atomic_gcra_matches_policy_and_resets_cleanly() {
        let limiter = AtomicGcra::try_from_parts(100, 2).expect("valid policy");
        assert!(limiter.try_acquire(0).is_ok());
        assert!(limiter.try_acquire(0).is_ok());
        let err = limiter.try_acquire(0).expect_err("burst exhausted");
        assert_eq!(err.retry_after_ms(), 100);
        assert_eq!(limiter.retry_after_ms(40), 60);
        assert!(limiter.try_acquire(100).is_ok());
        limiter.reset();
        assert_eq!(limiter.retry_after_ms(0), 0);
    }

    #[cfg(feature = "std")]
    #[test]
    fn concurrent_burst_admits_exact_quota_across_threads() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Barrier};

        let limiter = Arc::new(AtomicGcra::try_from_parts(1_000, 8).expect("valid policy"));
        let admitted = Arc::new(AtomicUsize::new(0));
        let barrier = Arc::new(Barrier::new(8));
        let mut handles = std::vec::Vec::new();

        for _ in 0..8 {
            let lim = Arc::clone(&limiter);
            let adm = Arc::clone(&admitted);
            let bar = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                bar.wait();
                for _ in 0..4 {
                    if lim.try_acquire(0).is_ok() {
                        adm.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }));
        }
        for h in handles {
            h.join().expect("thread");
        }
        assert_eq!(admitted.load(Ordering::SeqCst), 8, "exact burst admitted under contention");
    }
}
