//! Token-bucket rate limiting with explicit millisecond timestamps.
//!
//! Unlike the fixed and sliding windows, tokens refill continuously
//! at a configured rate and accumulate up to a bounded burst, so a
//! caller may spend saved capacity after an idle period. All times
//! are caller-supplied, keeping behavior deterministic on `no_std`
//! targets and in tests.

use alloc::collections::BTreeMap;
use alloc::string::String;

use crate::error::ResilienceError;

/// Milli-token scale: internal balances keep thousandths of a token so
/// sub-token refills at low rates accumulate without floating point.
const MILLI_PER_TOKEN: u64 = 1_000;

/// Tokens refilled per second by a [`TokenBucketLimiter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TokensPerSecond(u32);

impl TokensPerSecond {
    /// Creates a tokens-per-second rate; zero disables refill.
    #[must_use]
    pub const fn new(value: u32) -> Self {
        Self(value)
    }

    /// Returns the wrapped rate.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }
}

/// Maximum token balance accumulated by a [`TokenBucketLimiter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BurstTokens(u32);

impl BurstTokens {
    /// Creates a burst capacity; zero denies every call.
    #[must_use]
    pub const fn new(value: u32) -> Self {
        Self(value)
    }

    /// Returns the wrapped burst.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }
}

/// Token-bucket limiter refilling continuously at a fixed rate.
///
/// ```
/// use orion_resilience::quota_token::{BurstTokens, TokenBucketLimiter, TokensPerSecond};
///
/// let mut limiter = TokenBucketLimiter::new(TokensPerSecond::new(10), BurstTokens::new(2));
/// assert_eq!(limiter.check_and_consume("api", 0), Ok(1));
/// assert!(limiter.check_and_consume("api", 0).is_ok());
/// assert!(limiter.check_and_consume("api", 0).is_err());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TokenBucketLimiter {
    rate_per_sec: TokensPerSecond,
    burst: BurstTokens,
    max_entries: usize,
    buckets: BTreeMap<String, (u64, u64)>,
}

/// Default maximum number of tracked token-bucket keys.
pub const DEFAULT_MAX_TRACKED_BUCKETS: usize = 4_096;

impl TokenBucketLimiter {
    /// Creates a limiter refilling at `rate_per_sec` tokens per second
    /// with at most `burst` tokens accumulated per key.
    ///
    /// A zero `burst` denies every call. A zero rate never refills, so
    /// only the initial burst can be spent.
    #[must_use]
    pub fn new(rate_per_sec: TokensPerSecond, burst: BurstTokens) -> Self {
        Self { rate_per_sec, burst, max_entries: DEFAULT_MAX_TRACKED_BUCKETS, buckets: BTreeMap::new() }
    }

    /// Caps tracked buckets (`0` clamps to `1`).
    ///
    /// At the cap, full buckets are dropped first because they carry no state;
    /// otherwise the least-recently-refilled key is evicted deterministically.
    #[must_use]
    pub fn with_max_entries(mut self, max_entries: usize) -> Self {
        self.max_entries = max_entries.max(1);
        self
    }

    /// Returns how many key buckets are tracked.
    #[must_use]
    pub fn tracked(&self) -> usize {
        self.buckets.len()
    }

    /// Drops every tracked bucket that has refilled back to full burst capacity
    /// at `now_ms`, returning how many idle buckets were evicted.
    pub fn retain_active(&mut self, now_ms: u64) -> usize {
        let before = self.buckets.len();
        let cap_milli = u64::from(self.burst.get()) * MILLI_PER_TOKEN;
        let rate_per_sec = u64::from(self.rate_per_sec.get());
        self.buckets.retain(|_, state| {
            let (balance_milli, last_refill_ms) = *state;
            let elapsed_ms = now_ms.saturating_sub(last_refill_ms);
            let added_milli = elapsed_ms.saturating_mul(rate_per_sec);
            balance_milli.saturating_add(added_milli) < cap_milli
        });
        before.saturating_sub(self.buckets.len())
    }

    fn make_room(&mut self, now_ms: u64) {
        if self.buckets.len() < self.max_entries {
            return;
        }
        let _ = self.retain_active(now_ms);
        while self.buckets.len() >= self.max_entries {
            let victim = self
                .buckets
                .iter()
                .min_by_key(|(key, (_, last_refill_ms))| (*last_refill_ms, key.as_str()))
                .map(|(key, _)| key.clone());
            let Some(victim) = victim else {
                break;
            };
            self.buckets.remove(&victim);
        }
    }

    fn refilled(&self, state: (u64, u64), now_ms: u64) -> (u64, u64) {
        let (balance_milli, last_refill_ms) = state;
        let elapsed_ms = now_ms.saturating_sub(last_refill_ms);
        let added_milli =
            elapsed_ms.saturating_mul(u64::from(self.rate_per_sec.get()));
        let cap_milli = u64::from(self.burst.get()) * MILLI_PER_TOKEN;
        let balance_milli = balance_milli.saturating_add(added_milli).min(cap_milli);
        let last_refill_ms = if now_ms >= last_refill_ms { now_ms } else { last_refill_ms };
        (balance_milli, last_refill_ms)
    }

    /// Returns whole tokens available for `key` at `now_ms` without consuming.
    #[must_use]
    pub fn remaining(&self, key: &str, now_ms: u64) -> u32 {
        match self.buckets.get(key) {
            Some(state) => {
                let (balance_milli, _) = self.refilled(*state, now_ms);
                u32::try_from(balance_milli / MILLI_PER_TOKEN).unwrap_or(u32::MAX)
            }
            None => self.burst.get(),
        }
    }

    /// Checks and consumes one token for `key` at `now_ms`.
    ///
    /// # Errors
    ///
    /// Returns [`ResilienceError::RateLimited`] when fewer than one
    /// whole token is available; the balance is left unchanged.
    pub fn check_and_consume(&mut self, key: &str, now_ms: u64) -> Result<u32, ResilienceError> {
        self.try_acquire_n(key, now_ms, 1)
    }

    /// Checks and consumes `cost` tokens for `key` at `now_ms` atomically.
    ///
    /// A cost above the burst can never be satisfied and always fails
    /// without changing the balance. A zero cost succeeds without
    /// consuming anything.
    ///
    /// # Errors
    ///
    /// Returns [`ResilienceError::RateLimited`] when fewer than `cost`
    /// whole tokens are available; the balance is left unchanged.
    pub fn try_acquire_n(
        &mut self,
        key: &str,
        now_ms: u64,
        cost: u32,
    ) -> Result<u32, ResilienceError> {
        let cap_milli = u64::from(self.burst.get()) * MILLI_PER_TOKEN;
        if !self.buckets.contains_key(key) {
            self.make_room(now_ms);
        }
        let state = self.buckets.get(key).copied().unwrap_or((cap_milli, now_ms));
        let (balance_milli, _) = self.refilled(state, now_ms);
        let cost_milli = u64::from(cost) * MILLI_PER_TOKEN;
        let entry = self.buckets.entry(String::from(key)).or_insert((cap_milli, now_ms));
        if balance_milli < cost_milli {
            *entry = (balance_milli, now_ms.max(entry.1));
            return Err(ResilienceError::RateLimited);
        }
        let remaining_milli = balance_milli - cost_milli;
        *entry = (remaining_milli, now_ms.max(entry.1));
        Ok(u32::try_from(remaining_milli / MILLI_PER_TOKEN).unwrap_or(u32::MAX))
    }

    /// Returns the refill rate in tokens per second.
    #[must_use]
    pub const fn rate_per_sec(&self) -> TokensPerSecond {
        self.rate_per_sec
    }

    /// Returns the burst capacity in tokens.
    #[must_use]
    pub const fn burst(&self) -> BurstTokens {
        self.burst
    }

    /// Returns milliseconds until one whole token is available for `key` (0 when satisfied).
    #[must_use]
    pub fn retry_after_ms(&self, key: &str, now_ms: u64) -> u64 {
        let cap_milli = u64::from(self.burst.get()) * MILLI_PER_TOKEN;
        let state = self.buckets.get(key).copied().unwrap_or((cap_milli, now_ms));
        let (balance_milli, _) = self.refilled(state, now_ms);
        if balance_milli >= MILLI_PER_TOKEN {
            return 0;
        }
        let rate = u64::from(self.rate_per_sec.get());
        if rate == 0 {
            return u64::MAX;
        }
        let missing = MILLI_PER_TOKEN - balance_milli;
        missing.div_ceil(rate)
    }

    /// Refunds one token to `key`, capped at the burst.
    pub fn release(&mut self, key: &str) {
        let cap_milli = u64::from(self.burst.get()) * MILLI_PER_TOKEN;
        if let Some(entry) = self.buckets.get_mut(key) {
            entry.0 = entry.0.saturating_add(MILLI_PER_TOKEN).min(cap_milli);
        }
    }

    /// Drops the balance of `key`; the next call starts from a full bucket.
    pub fn reset(&mut self, key: &str) {
        let _ = self.buckets.remove(key);
    }
}

#[cfg(test)]
mod tests {
    use super::{BurstTokens, TokenBucketLimiter, TokensPerSecond};

    fn token_limiter(rate_per_sec: u32, burst: u32) -> TokenBucketLimiter {
        TokenBucketLimiter::new(TokensPerSecond::new(rate_per_sec), BurstTokens::new(burst))
    }

    #[test]
    fn public_types_are_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<TokenBucketLimiter>();
        assert_send_sync::<TokensPerSecond>();
        assert_send_sync::<BurstTokens>();
    }

    #[test]
    fn burst_exhausts_then_denies_without_consuming() {
        let mut limiter = token_limiter(10, 2);
        assert_eq!(limiter.check_and_consume("api", 0), Ok(1));
        assert_eq!(limiter.check_and_consume("api", 0), Ok(0));
        assert!(limiter.check_and_consume("api", 0).is_err(), "empty bucket denies");
        assert_eq!(limiter.remaining("api", 0), 0);
        assert_eq!(limiter.check_and_consume("other", 0), Ok(1));
    }

    #[test]
    fn refill_accumulates_fractionally_until_a_whole_token() {
        let mut limiter = token_limiter(1, 1);
        assert_eq!(limiter.check_and_consume("api", 0), Ok(0));
        assert!(limiter.check_and_consume("api", 500).is_err(), "half token is not spendable");
        assert_eq!(limiter.remaining("api", 999), 0);
        assert_eq!(limiter.check_and_consume("api", 1_000), Ok(0));
    }

    #[test]
    fn refill_is_capped_at_burst_after_long_idle() {
        let mut limiter = token_limiter(100, 3);
        assert_eq!(limiter.check_and_consume("api", 0), Ok(2));
        assert_eq!(limiter.remaining("api", 60_000), 3);
        assert_eq!(limiter.try_acquire_n("api", 60_000, 3), Ok(0));
    }

    #[test]
    fn cost_above_balance_never_partially_consumes() {
        let mut limiter = token_limiter(1, 5);
        assert_eq!(limiter.try_acquire_n("api", 0, 3), Ok(2));
        assert!(limiter.try_acquire_n("api", 0, 3).is_err(), "cost above balance denies");
        assert_eq!(limiter.remaining("api", 0), 2, "failed acquire leaves balance intact");
        assert!(limiter.try_acquire_n("api", 0, 6).is_err(), "cost above burst always denies");
        assert_eq!(limiter.try_acquire_n("api", 0, 0), Ok(2), "zero cost is a no-op");
    }

    #[test]
    fn backwards_clock_never_mints_tokens() {
        let mut limiter = token_limiter(10, 1);
        assert_eq!(limiter.check_and_consume("api", 10_000), Ok(0));
        assert!(limiter.check_and_consume("api", 5_000).is_err(), "backwards time adds nothing");
        assert_eq!(limiter.remaining("api", 10_050), 0);
        assert_eq!(limiter.check_and_consume("api", 10_100), Ok(0));
    }

    #[test]
    fn zero_rate_spends_only_the_initial_burst() {
        let mut limiter = token_limiter(0, 2);
        assert_eq!(limiter.check_and_consume("api", 0), Ok(1));
        assert_eq!(limiter.check_and_consume("api", 1_000_000), Ok(0));
        assert!(limiter.check_and_consume("api", 2_000_000).is_err());
    }

    #[test]
    fn zero_burst_denies_every_paid_call_but_not_zero_cost() {
        let mut limiter = token_limiter(10, 0);
        assert!(limiter.check_and_consume("api", 0).is_err(), "zero burst denies");
        assert_eq!(limiter.remaining("api", 1_000_000), 0);
        assert_eq!(limiter.try_acquire_n("api", 1_000_000, 0), Ok(0));
    }

    #[test]
    fn huge_elapsed_saturates_at_burst_without_overflow() {
        let mut limiter = token_limiter(1, 2);
        assert_eq!(limiter.check_and_consume("api", 0), Ok(1));
        assert_eq!(limiter.remaining("api", u64::MAX / 2), 2);
        assert_eq!(limiter.check_and_consume("api", u64::MAX / 2), Ok(1));
    }

    #[test]
    fn release_refunds_capped_at_burst_and_reset_restores_full() {
        let mut limiter = token_limiter(1, 2);
        assert_eq!(limiter.check_and_consume("api", 0), Ok(1));
        limiter.release("api");
        limiter.release("api");
        assert_eq!(limiter.remaining("api", 0), 2, "refund is capped at burst");
        assert_eq!(limiter.check_and_consume("api", 0), Ok(1));
        limiter.reset("api");
        assert_eq!(limiter.remaining("api", 0), 2);
    }

    #[test]
    fn bounded_buckets_never_exceed_cap() {
        let mut limiter = token_limiter(1, 2).with_max_entries(4);
        for index in 0..50 {
            let key = alloc::format!("api-{index}");
            let _ = limiter.check_and_consume(&key, 0);
        }
        assert_eq!(limiter.tracked(), 4, "arbitrary keys stay bounded");
        let mut full = token_limiter(1, 2).with_max_entries(2);
        assert_eq!(full.check_and_consume("a", 0), Ok(1));
        assert_eq!(full.check_and_consume("b", 0), Ok(1));
        assert_eq!(full.tracked(), 2);
        assert_eq!(full.check_and_consume("c", 0), Ok(1), "new key fits after deterministic eviction");
        assert_eq!(full.tracked(), 2);
    }

    #[test]
    fn retain_active_evicts_only_refilled_entries_and_returns_count() {
        let mut limiter = token_limiter(1, 2);
        assert_eq!(limiter.check_and_consume("idle", 0), Ok(1));
        assert_eq!(limiter.try_acquire_n("busy", 0, 2), Ok(0));
        assert_eq!(limiter.tracked(), 2);

        // At t = 1000 ms, "idle" is back at burst (2) while "busy" only has 1 token.
        let evicted = limiter.retain_active(1_000);
        assert_eq!(evicted, 1);
        assert_eq!(limiter.tracked(), 1);
        assert_eq!(limiter.remaining("busy", 1_000), 1);

        // At t = 2000 ms, "busy" has also refilled to full burst.
        assert_eq!(limiter.retain_active(2_000), 1);
        assert_eq!(limiter.tracked(), 0);
    }
}
