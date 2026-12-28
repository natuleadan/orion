//! Generic Cell Rate Algorithm (GCRA) rate limiting with an injected clock.
//!
//! GCRA admits traffic against a theoretical arrival time (TAT) per key:
//! conforming arrivals spaced by the emission interval plus a bounded
//! burst tolerance. The decision is pure arithmetic over one `u64` per
//! key, so the same policy also drives a caller-persisted TAT: read the
//! stored value, call [`GcraPolicy::decide`], and persist the admitted
//! TAT with a compare-and-swap. Rejections write nothing and report the
//! exact wait until the next conforming arrival. No clock, network, or
//! disk access happens here; every timestamp is supplied by the caller.

use alloc::collections::BTreeMap;
use alloc::string::String;
use core::fmt;

/// Emission interval between conforming arrivals, in milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EmissionIntervalMs(u64);

impl EmissionIntervalMs {
    /// Creates an emission interval; zero is rejected.
    #[must_use]
    pub const fn try_new(ms: u64) -> Option<Self> {
        if ms == 0 { None } else { Some(Self(ms)) }
    }

    /// Returns the interval in milliseconds.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Burst size: how many arrivals may bunch before pacing applies.
///
/// A burst of one is exact pacing with no tolerance; larger bursts let
/// that many arrivals pass immediately and then pace at the interval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct GcraBurst(u32);

impl GcraBurst {
    /// Creates a burst size; zero is rejected.
    #[must_use]
    pub const fn try_new(burst: u32) -> Option<Self> {
        if burst == 0 { None } else { Some(Self(burst)) }
    }

    /// Returns the burst size.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }
}

/// Outcome of one GCRA decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum GcraDecision {
    /// The arrival conforms; persist `tat_ms` as the key's new TAT.
    Admitted {
        /// Theoretical arrival time after this admission.
        tat_ms: u64,
    },
    /// The arrival does not conform; the stored TAT stays unchanged.
    Rejected {
        /// Exact wait in milliseconds until an arrival can conform.
        retry_after_ms: u64,
    },
}

/// Why a GCRA admission was refused, carrying the exact wait.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct GcraRejection {
    retry_after_ms: u64,
}

impl GcraRejection {
    /// Creates a rejection with an exact wait in milliseconds.
    #[must_use]
    pub const fn new(retry_after_ms: u64) -> Self {
        Self { retry_after_ms }
    }

    /// Returns the exact wait in milliseconds until a retry can conform.
    #[must_use]
    pub const fn retry_after_ms(self) -> u64 {
        self.retry_after_ms
    }
}

impl fmt::Display for GcraRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "gcra rate limited; retry after {} ms", self.retry_after_ms)
    }
}

impl core::error::Error for GcraRejection {}

/// Immutable GCRA parameters: emission interval plus burst tolerance.
///
/// The tolerance is `(burst - 1) * interval`, the most an arrival may
/// be ahead of its theoretical slot and still conform.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct GcraPolicy {
    interval: EmissionIntervalMs,
    burst: GcraBurst,
    tolerance_ms: u64,
}

impl GcraPolicy {
    /// Creates a policy, rejecting a zero interval, a zero burst, or a
    /// tolerance that overflows `u64`.
    #[must_use]
    pub fn try_new(interval: EmissionIntervalMs, burst: GcraBurst) -> Option<Self> {
        let tolerance_ms = u64::from(burst.get() - 1).checked_mul(interval.get())?;
        Some(Self { interval, burst, tolerance_ms })
    }

    /// Convenience constructor from raw values; `None` means invalid input.
    #[must_use]
    pub fn try_from_parts(interval_ms: u64, burst: u32) -> Option<Self> {
        Self::try_new(EmissionIntervalMs::try_new(interval_ms)?, GcraBurst::try_new(burst)?)
    }

    /// Returns the emission interval.
    #[must_use]
    pub const fn interval(self) -> EmissionIntervalMs {
        self.interval
    }

    /// Returns the burst size.
    #[must_use]
    pub const fn burst(self) -> GcraBurst {
        self.burst
    }

    /// Returns the burst tolerance in milliseconds.
    #[must_use]
    pub const fn tolerance_ms(self) -> u64 {
        self.tolerance_ms
    }

    /// Decides one arrival against a stored TAT without mutating state.
    ///
    /// `tat_ms` is the key's stored theoretical arrival time, or `None`
    /// for a key that has never been admitted. A zero `cost` always
    /// conforms and leaves the TAT untouched. Clock regression never
    /// mints credit: the base is `max(now_ms, tat_ms)`, and the stored
    /// TAT only moves forward on admission. Conformance for
    /// `cost > 1` is checked on that base before advancing by
    /// `cost * interval`, so one batch can group more units than the
    /// burst size at a single instant; the stateful limiter treats a
    /// zero cost as a pure no-op that creates no state.
    #[must_use]
    pub fn decide(self, tat_ms: Option<u64>, now_ms: u64, cost: u32) -> GcraDecision {
        if cost == 0 {
            return GcraDecision::Admitted { tat_ms: tat_ms.unwrap_or(now_ms) };
        }
        let base = tat_ms.map_or(now_ms, |tat| tat.max(now_ms));
        let ahead = base - now_ms;
        if ahead > self.tolerance_ms {
            return GcraDecision::Rejected { retry_after_ms: ahead - self.tolerance_ms };
        }
        let Some(step) = self.interval.get().checked_mul(u64::from(cost)) else {
            return GcraDecision::Rejected { retry_after_ms: u64::MAX };
        };
        match base.checked_add(step) {
            Some(tat_ms) => GcraDecision::Admitted { tat_ms },
            None => GcraDecision::Rejected { retry_after_ms: u64::MAX },
        }
    }
}

/// Default upper bound on tracked keys in [`GcraLimiter`].
pub const DEFAULT_MAX_TRACKED_KEYS: usize = 4_096;

/// Stateful in-memory GCRA limiter: one TAT per key behind a policy.
///
/// ```
/// use orion_resilience::quota_gcra::{EmissionIntervalMs, GcraBurst, GcraLimiter};
///
/// let mut limiter = GcraLimiter::try_from_parts(100, 1).expect("valid policy");
/// assert!(limiter.try_acquire("api", 0).is_ok());
/// let rejection = limiter.try_acquire("api", 40).expect_err("paced");
/// assert_eq!(rejection.retry_after_ms(), 60);
/// assert!(limiter.try_acquire("api", 100).is_ok());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcraLimiter {
    policy: GcraPolicy,
    tats: BTreeMap<String, u64>,
    max_entries: usize,
}

impl GcraLimiter {
    /// Creates a limiter from a validated policy.
    #[must_use]
    pub fn new(policy: GcraPolicy) -> Self {
        Self {
            policy,
            tats: BTreeMap::new(),
            max_entries: DEFAULT_MAX_TRACKED_KEYS,
        }
    }

    /// Sets the maximum number of tracked keys (`>= 1`).
    #[must_use]
    pub fn with_max_entries(mut self, max_entries: usize) -> Self {
        self.max_entries = max_entries.max(1);
        self
    }

    /// Evicts every tracked key whose TAT has elapsed (`tat <= now_ms`),
    /// returning how many idle keys were removed.
    pub fn retain_active(&mut self, now_ms: u64) -> usize {
        let before = self.tats.len();
        self.tats.retain(|_, tat| *tat > now_ms);
        before.saturating_sub(self.tats.len())
    }

    fn make_room(&mut self, now_ms: u64) {
        if self.tats.len() < self.max_entries {
            return;
        }
        let _ = self.retain_active(now_ms);
        while self.tats.len() >= self.max_entries {
            let victim = self
                .tats
                .iter()
                .min_by_key(|(key, tat)| (**tat, key.as_str()))
                .map(|(key, _)| key.clone());
            let Some(victim) = victim else {
                break;
            };
            self.tats.remove(&victim);
        }
    }

    /// Convenience constructor from raw values; `None` means invalid input.
    #[must_use]
    pub fn try_from_parts(interval_ms: u64, burst: u32) -> Option<Self> {
        Some(Self::new(GcraPolicy::try_from_parts(interval_ms, burst)?))
    }

    /// Returns the limiter policy.
    #[must_use]
    pub const fn policy(&self) -> GcraPolicy {
        self.policy
    }

    /// Admits one unit for `key` at `now_ms`, or reports the exact wait.
    ///
    /// # Errors
    ///
    /// Returns [`GcraRejection`] with the exact `retry_after_ms` when the
    /// arrival does not conform; the stored TAT is left unchanged.
    pub fn try_acquire(&mut self, key: &str, now_ms: u64) -> Result<(), GcraRejection> {
        self.try_acquire_cost(key, now_ms, 1)
    }

    /// Admits `cost` units for `key` at `now_ms`, or reports the exact wait.
    ///
    /// # Errors
    ///
    /// Returns [`GcraRejection`] when the arrival does not conform. A
    /// zero cost always succeeds without moving the TAT.
    pub fn try_acquire_cost(
        &mut self,
        key: &str,
        now_ms: u64,
        cost: u32,
    ) -> Result<(), GcraRejection> {
        if cost == 0 {
            return Ok(());
        }
        let stored = self.tats.get(key).copied();
        match self.policy.decide(stored, now_ms, cost) {
            GcraDecision::Admitted { tat_ms } => {
                if !self.tats.contains_key(key) {
                    self.make_room(now_ms);
                }
                self.tats.insert(String::from(key), tat_ms);
                Ok(())
            }
            GcraDecision::Rejected { retry_after_ms } => {
                Err(GcraRejection::new(retry_after_ms))
            }
        }
    }

    /// Returns the exact wait for `key` to conform at `now_ms` with cost 1.
    #[must_use]
    pub fn retry_after_ms(&self, key: &str, now_ms: u64) -> u64 {
        match self.policy.decide(self.tats.get(key).copied(), now_ms, 1) {
            GcraDecision::Admitted { .. } => 0,
            GcraDecision::Rejected { retry_after_ms } => retry_after_ms,
        }
    }

    /// Returns the stored TAT for `key`, if it has ever been admitted.
    #[must_use]
    pub fn tat_ms(&self, key: &str) -> Option<u64> {
        self.tats.get(key).copied()
    }

    /// Drops the state of `key`; the next arrival starts a fresh schedule.
    pub fn reset(&mut self, key: &str) {
        let _ = self.tats.remove(key);
    }

    /// Returns how many keys currently carry state.
    #[must_use]
    pub fn tracked(&self) -> usize {
        self.tats.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limiter(interval_ms: u64, burst: u32) -> GcraLimiter {
        GcraLimiter::try_from_parts(interval_ms, burst).expect("valid policy")
    }

    #[test]
    fn invalid_configuration_is_rejected() {
        assert!(EmissionIntervalMs::try_new(0).is_none(), "zero interval");
        assert!(GcraBurst::try_new(0).is_none(), "zero burst");
        assert!(GcraPolicy::try_from_parts(0, 1).is_none(), "zero interval policy");
        assert!(GcraPolicy::try_from_parts(100, 0).is_none(), "zero burst policy");
        assert!(
            GcraPolicy::try_from_parts(u64::MAX / 2 + 1, 3).is_none(),
            "tolerance overflow"
        );
        assert!(
            GcraPolicy::try_from_parts(u64::MAX, 1).is_some(),
            "burst one has zero tolerance"
        );
        assert!(GcraPolicy::try_from_parts(100, 3).is_some(), "valid policy");
    }

    #[test]
    fn burst_one_paces_exactly() {
        let mut limiter = limiter(100, 1);
        assert!(limiter.try_acquire("api", 0).is_ok(), "first arrival");
        assert_eq!(limiter.tat_ms("api"), Some(100), "tat advanced by interval");
        let rejected = limiter.try_acquire("api", 40).expect_err("paced");
        assert_eq!(rejected.retry_after_ms(), 60, "exact wait to the slot");
        assert_eq!(limiter.tat_ms("api"), Some(100), "rejection does not move tat");
        assert!(limiter.try_acquire("api", 100).is_ok(), "at the slot");
        assert_eq!(limiter.tat_ms("api"), Some(200), "tat advanced again");
    }

    #[test]
    fn burst_tolerance_absorbs_then_paces() {
        let mut limiter = limiter(100, 3);
        assert_eq!(limiter.policy().tolerance_ms(), 200, "tau = (burst-1)*interval");
        for _ in 0..3 {
            assert!(limiter.try_acquire("api", 0).is_ok(), "burst arrival");
        }
        assert_eq!(limiter.tat_ms("api"), Some(300), "three slots consumed");
        let rejected = limiter.try_acquire("api", 0).expect_err("burst spent");
        assert_eq!(rejected.retry_after_ms(), 100, "wait until tat-tau");
        assert!(limiter.try_acquire("api", 100).is_ok(), "earliest conforming retry");
    }

    #[test]
    fn clock_regression_never_mints_credit() {
        let mut limiter = limiter(100, 3);
        for _ in 0..3 {
            assert!(limiter.try_acquire("api", 0).is_ok(), "burst arrival");
        }
        let rejected = limiter.try_acquire("api", 10).expect_err("still ahead");
        assert_eq!(rejected.retry_after_ms(), 90, "wait measured from tat, not now");
        let regressed = limiter.try_acquire("api", 0).expect_err("regression");
        assert_eq!(regressed.retry_after_ms(), 100, "earlier clock waits longer");
        assert_eq!(limiter.tat_ms("api"), Some(300), "tat never moves backward");
    }

    #[test]
    fn cost_and_zero_cost_semantics() {
        let mut limiter = limiter(100, 3);
        assert!(limiter.try_acquire_cost("api", 0, 0).is_ok(), "zero cost is a no-op");
        assert_eq!(limiter.tat_ms("api"), None, "zero cost creates no state");
        limiter.reset("api");
        assert!(limiter.try_acquire_cost("api", 0, 2).is_ok(), "cost two within burst");
        assert_eq!(limiter.tat_ms("api"), Some(200), "two intervals consumed");
        assert!(limiter.try_acquire_cost("api", 0, 2).is_ok(), "second cost within tau");
        assert_eq!(limiter.tat_ms("api"), Some(400), "four intervals consumed");
        let rejected = limiter.try_acquire("api", 0).expect_err("tolerance spent");
        assert_eq!(rejected.retry_after_ms(), 200, "exact wait to tat-tau");
    }

    #[test]
    fn keys_are_independent_and_resettable() {
        let mut limiter = limiter(100, 1);
        assert!(limiter.try_acquire("a", 0).is_ok(), "a first");
        assert!(limiter.try_acquire("b", 0).is_ok(), "b independent");
        assert_eq!(limiter.tracked(), 2, "two keys tracked");
        assert_eq!(limiter.retry_after_ms("a", 0), 100, "a waits");
        assert_eq!(limiter.retry_after_ms("missing", 0), 0, "unknown key conforms");
        limiter.reset("a");
        assert_eq!(limiter.tat_ms("a"), None, "a forgotten");
        assert!(limiter.try_acquire("a", 0).is_ok(), "a fresh after reset");
    }

    #[test]
    fn pure_decide_supports_caller_persisted_tat() {
        let policy = GcraPolicy::try_from_parts(100, 2).expect("valid policy");
        let first = policy.decide(None, 0, 1);
        assert_eq!(first, GcraDecision::Admitted { tat_ms: 100 }, "first admission");
        let second = policy.decide(Some(100), 0, 1);
        assert_eq!(second, GcraDecision::Admitted { tat_ms: 200 }, "second within tau");
        let third = policy.decide(Some(100), 0, 1);
        assert_eq!(
            third,
            GcraDecision::Admitted { tat_ms: 200 },
            "same stored tat decides identically for a CAS retry"
        );
        let late = policy.decide(Some(200), 0, 1);
        assert_eq!(
            late,
            GcraDecision::Rejected { retry_after_ms: 100 },
            "stale tat reports exact wait"
        );
    }
}
