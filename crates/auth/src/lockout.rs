//! Per-subject MFA lockout with sliding failure windows.
//!
//! Counts consecutive failures inside `window_ms`; at `max_attempts` the
//! subject locks for `lock_ms`. Any success clears the record.

use alloc::collections::BTreeMap;
use alloc::string::String;

use crate::error::AccessFailure;

/// Consecutive MFA failures before the lock engages.
pub const DEFAULT_MAX_ATTEMPTS: u32 = 5;

/// Sliding window holding consecutive failures together (ms).
pub const DEFAULT_WINDOW_MS: u64 = 300_000;

/// Lock duration once the attempt budget is exhausted (ms).
pub const DEFAULT_LOCK_MS: u64 = 900_000;

#[derive(Debug, Clone)]
struct AttemptRecord {
    count: u32,
    window_start_ms: u64,
    locked_until_ms: u64,
}

/// Tracks MFA failures per subject and enforces temporary locks.
#[derive(Debug, Default, Clone)]
pub struct MfaLockout {
    attempts: BTreeMap<String, AttemptRecord>,
    max_attempts: u32,
    window_ms: u64,
    lock_ms: u64,
}

impl MfaLockout {
    /// Creates a lockout with explicit budgets (all zero-safe: zeros lock on first failure).
    pub fn new(max_attempts: u32, window_ms: u64, lock_ms: u64) -> Self {
        Self {
            attempts: BTreeMap::new(),
            max_attempts,
            window_ms,
            lock_ms,
        }
    }
    /// Creates a lockout with conservative defaults (5 attempts, 5 min window, 15 min lock).
    pub fn with_defaults() -> Self {
        Self::new(DEFAULT_MAX_ATTEMPTS, DEFAULT_WINDOW_MS, DEFAULT_LOCK_MS)
    }
    /// Rejects locked subjects with [`AccessFailure::AccountLocked`].
    ///
    /// # Errors
    ///
    /// Returns [`AccessFailure::AccountLocked`] while the lock is live.
    pub fn check(&self, subject: &str, now_ms: u64) -> Result<(), AccessFailure> {
        if let Some(record) = self.attempts.get(subject)
            && now_ms < record.locked_until_ms
        {
            return Err(AccessFailure::AccountLocked);
        }
        Ok(())
    }
    /// Clears the failure record after a successful verification.
    pub fn record_success(&mut self, subject: &str) {
        self.attempts.remove(subject);
    }
    /// Records a failure, engaging the lock when the budget is exhausted.
    pub fn record_failure(&mut self, subject: &str, now_ms: u64) {
        let budget = self.max_attempts.max(1);
        let window = self.window_ms;
        let lock_for = self.lock_ms;
        let record = self
            .attempts
            .entry(String::from(subject))
            .or_insert(AttemptRecord {
                count: 0,
                window_start_ms: now_ms,
                locked_until_ms: 0,
            });
        if now_ms.saturating_sub(record.window_start_ms) > window {
            record.count = 1;
            record.window_start_ms = now_ms;
        } else {
            record.count = record.count.saturating_add(1);
        }
        if record.count >= budget {
            record.locked_until_ms = now_ms.saturating_add(lock_for);
        }
    }
}
