//! Lock-free atomic retry allowance preventing retry storms (`no_std`, zero allocations).

use core::sync::atomic::{AtomicU64, Ordering};

/// Cache-line-aligned atomic credit pool shared across callers to bound aggregate retries.
///
/// Successful primary calls replenish `credit_step` credits up to `max_credits`; each retry
/// attempt atomically deducts `cost` credits via CAS and aborts when credits run out.
#[repr(align(64))]
#[derive(Debug)]
pub struct RetryAllowance {
    max_credits: u64,
    credit_step: u64,
    credits: AtomicU64,
}

impl RetryAllowance {
    /// Initializes a full allowance starting at `max_credits`.
    #[must_use]
    pub const fn full(max_credits: u64, credit_step: u64) -> Self {
        Self::seeded(max_credits, max_credits, credit_step)
    }

    /// Initializes an allowance with `initial_credits` clamped to `max_credits`.
    #[must_use]
    pub const fn seeded(max_credits: u64, initial_credits: u64, credit_step: u64) -> Self {
        let clamped = if initial_credits > max_credits {
            max_credits
        } else {
            initial_credits
        };
        Self {
            max_credits,
            credit_step,
            credits: AtomicU64::new(clamped),
        }
    }

    /// Current remaining credits.
    #[must_use]
    pub fn remaining(&self) -> u64 {
        self.credits.load(Ordering::Acquire)
    }

    /// Configured upper credit bound.
    #[must_use]
    pub const fn limit(&self) -> u64 {
        self.max_credits
    }

    /// Credits added per [`Self::credit_success`] call.
    #[must_use]
    pub const fn credit_step(&self) -> u64 {
        self.credit_step
    }

    /// Adds `delta` credits, clamping at `max_credits`, and yields the new balance.
    pub fn credit(&self, delta: u64) -> u64 {
        if delta == 0 || self.max_credits == 0 {
            return self.remaining();
        }
        let mut observed = self.credits.load(Ordering::Relaxed);
        loop {
            let updated = observed.saturating_add(delta).min(self.max_credits);
            if updated == observed {
                return observed;
            }
            match self.credits.compare_exchange_weak(
                observed,
                updated,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return updated,
                Err(actual) => observed = actual,
            }
        }
    }

    /// Replenishes one successful primary operation (`credit_step` credits).
    pub fn credit_success(&self) -> u64 {
        self.credit(self.credit_step)
    }

    /// Atomically deducts `cost` credits for a retry attempt.
    ///
    /// Deducts `cost` and yields `true` if enough credits exist; otherwise leaves the counter
    /// intact and yields `false`. A zero `cost` succeeds immediately.
    #[must_use]
    pub fn consume(&self, cost: u64) -> bool {
        if cost == 0 {
            return true;
        }
        let mut observed = self.credits.load(Ordering::Relaxed);
        loop {
            if observed < cost {
                return false;
            }
            let updated = observed - cost;
            match self.credits.compare_exchange_weak(
                observed,
                updated,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(actual) => observed = actual,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::RetryAllowance;

    #[test]
    fn allowance_deducts_atomically_and_refills_capped_at_limit() {
        let allowance = RetryAllowance::seeded(10, 3, 2);
        assert_eq!(allowance.remaining(), 3);
        assert!(allowance.consume(2));
        assert_eq!(allowance.remaining(), 1);
        assert!(!allowance.consume(2), "insufficient credits must not deduct");
        assert_eq!(allowance.remaining(), 1);

        assert_eq!(allowance.credit_success(), 3);
        assert_eq!(allowance.credit(50), 10, "credits cap at limit");
        assert!(allowance.consume(0));
        assert_eq!(allowance.remaining(), 10);
    }
}
