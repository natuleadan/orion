//! Per-subject lockout with anchored failure windows.
//!
//! Counts consecutive failures inside a window anchored at the first
//! failure; at `max_attempts` the subject locks for `lock_ms`. Any
//! success clears the record. The same
//! tracker serves MFA steps ([`MfaLockout`]) and login attempts
//! ([`LoginLockout`], keyed by username or account id); persistence
//! across instances is the consumer's adapter choice, this tracker is
//! the in-memory reference semantics.

use alloc::collections::BTreeMap;
use alloc::string::String;

use crate::error::AccessFailure;

/// Consecutive failures before the lock engages.
pub const DEFAULT_MAX_ATTEMPTS: u32 = 5;

/// Anchored window holding consecutive failures together (ms).
pub const DEFAULT_WINDOW_MS: u64 = 300_000;

/// Lock duration once the attempt budget is exhausted (ms).
pub const DEFAULT_LOCK_MS: u64 = 900_000;

/// Default maximum number of tracked subjects in one in-memory lockout table.
pub const DEFAULT_MAX_ENTRIES: usize = 10_000;

#[derive(Debug, Clone)]
struct AttemptRecord {
    count: u32,
    window_start_ms: u64,
    locked_until_ms: u64,
}

/// Tracks consecutive failures per subject and enforces temporary locks.
///
/// # Examples
///
/// ```
/// use orion_auth::MfaLockout;
///
/// let mut lockout = MfaLockout::new(2, 60_000, 60_000);
/// lockout.record_failure("amy", 0);
/// assert!(lockout.check("amy", 1).is_ok());
/// lockout.record_failure("amy", 2);
/// assert_eq!(lockout.check("amy", 3), Err(orion_auth::AccessFailure::AccountLocked));
/// ```
#[derive(Debug, Clone)]
pub struct MfaLockout {
    attempts: BTreeMap<String, AttemptRecord>,
    max_attempts: u32,
    window_ms: u64,
    lock_ms: u64,
    max_entries: usize,
}

impl Default for MfaLockout {
    fn default() -> Self {
        Self::with_defaults()
    }
}

impl MfaLockout {
    /// Creates a lockout with explicit budgets (all zero-safe: zeros lock on first failure).
    pub fn new(max_attempts: u32, window_ms: u64, lock_ms: u64) -> Self {
        Self {
            attempts: BTreeMap::new(),
            max_attempts,
            window_ms,
            lock_ms,
            max_entries: DEFAULT_MAX_ENTRIES,
        }
    }
    /// Creates a lockout with conservative defaults (5 attempts, 5 min window, 15 min lock).
    pub fn with_defaults() -> Self {
        Self::new(DEFAULT_MAX_ATTEMPTS, DEFAULT_WINDOW_MS, DEFAULT_LOCK_MS)
    }
    /// Caps tracked subjects (`0` clamps to `1`).
    ///
    /// Expired records are swept only when a new subject arrives at the cap; if
    /// every record is still live, the record with the smallest
    /// `(locked_until_ms, window_start_ms, subject)` is evicted deterministically
    /// and the trade-off is documented: bounded memory can forget one failure
    /// streak when attacker-controlled subjects exceed the configured cap.
    #[must_use]
    pub fn with_max_entries(mut self, max_entries: usize) -> Self {
        self.max_entries = max_entries.max(1);
        self
    }

    /// Returns how many subjects currently carry a failure record.
    #[must_use]
    pub fn tracked(&self) -> usize {
        self.attempts.len()
    }

    fn make_room(&mut self, now_ms: u64) {
        if self.attempts.len() < self.max_entries {
            return;
        }
        let window_ms = self.window_ms;
        self.attempts.retain(|_, record| {
            let expiry = record
                .locked_until_ms
                .max(record.window_start_ms.saturating_add(window_ms));
            now_ms <= expiry
        });
        while self.attempts.len() >= self.max_entries {
            let victim = self
                .attempts
                .iter()
                .min_by_key(|(subject, record)| {
                    (record.locked_until_ms, record.window_start_ms, subject.as_str())
                })
                .map(|(subject, _)| subject.clone());
            let Some(victim) = victim else {
                break;
            };
            self.attempts.remove(&victim);
        }
    }
    /// Rejects locked subjects with [`AccessFailure::AccountLocked`].
    ///
    /// # Errors
    ///
    /// Returns [`AccessFailure::AccountLocked`] while the lock is live.
    #[expect(
        clippy::same_name_method,
        reason = "inherent API predates the port trait; the trait forwards here"
    )]
    pub fn check(&self, subject: &str, now_ms: u64) -> Result<(), AccessFailure> {
        if let Some(record) = self.attempts.get(subject)
            && now_ms < record.locked_until_ms
        {
            return Err(AccessFailure::AccountLocked);
        }
        Ok(())
    }
    /// Clears the failure record after a successful verification.
    #[expect(
        clippy::same_name_method,
        reason = "inherent API predates the port trait; the trait forwards here"
    )]
    pub fn record_success(&mut self, subject: &str) {
        self.attempts.remove(subject);
    }
    /// Records a failure, engaging the lock when the budget is exhausted.
    ///
    /// Callers should [`check`](MfaLockout::check) first: recording a
    /// failure while locked re-arms the lock from `now_ms`, so repeated
    /// failures extend it. The window stays anchored at the first
    /// failure of the current streak; a failure exactly `window_ms`
    /// after that anchor still counts in the same window, and only a
    /// later failure restarts the count from one.
    #[expect(
        clippy::same_name_method,
        reason = "inherent API predates the port trait; the trait forwards here"
    )]
    pub fn record_failure(&mut self, subject: &str, now_ms: u64) {
        let budget = self.max_attempts.max(1);
        let window = self.window_ms;
        let lock_for = self.lock_ms;
        if !self.attempts.contains_key(subject) {
            self.make_room(now_ms);
        }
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

/// Login lockout with the same anchored-window semantics as [`MfaLockout`],
/// keyed by account subject (username or account id) instead of MFA subject.
pub type LoginLockout = MfaLockout;

/// Pluggable login-attempt lockout port.
///
/// The in-memory [`MfaLockout`] is the reference adapter; persistent
/// implementations (shared across instances via a database pool or a
/// KV connection owned by the consumer) implement this trait so the
/// login composition depends on the port, not the concrete store.
///
/// # Examples
///
/// ```
/// use orion_auth::{AccessFailure, LoginAttemptPort, LoginLockout};
///
/// let mut port: Box<dyn LoginAttemptPort> = Box::new(LoginLockout::new(2, 60_000, 60_000));
/// port.record_failure("amy", 0);
/// assert!(port.check("amy", 1).is_ok());
/// port.record_failure("amy", 2);
/// assert_eq!(port.check("amy", 3), Err(AccessFailure::AccountLocked));
/// port.record_success("amy");
/// assert!(port.check("amy", 4).is_ok());
/// ```
pub trait LoginAttemptPort: Send + Sync {
    /// Rejects locked subjects; see [`MfaLockout::check`].
    ///
    /// # Errors
    ///
    /// Returns [`AccessFailure::AccountLocked`] while the lock is live.
    fn check(&self, subject: &str, now_ms: u64) -> Result<(), AccessFailure>;

    /// Clears the failure record after a successful verification.
    fn record_success(&mut self, subject: &str);

    /// Records a failure, engaging the lock when the budget is exhausted.
    fn record_failure(&mut self, subject: &str, now_ms: u64);
}

impl LoginAttemptPort for MfaLockout {
    fn check(&self, subject: &str, now_ms: u64) -> Result<(), AccessFailure> {
        MfaLockout::check(self, subject, now_ms)
    }

    fn record_success(&mut self, subject: &str) {
        MfaLockout::record_success(self, subject);
    }

    fn record_failure(&mut self, subject: &str, now_ms: u64) {
        MfaLockout::record_failure(self, subject, now_ms);
    }
}

#[cfg(test)]
#[path = "lockout_tests.rs"]
mod lockout_tests;
