//! Sliding-window rate limiting keyed by explicit millisecond timestamps.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;

use crate::error::ResilienceError;

/// Trailing-window limiter retaining one timestamp per admitted call.
///
/// Unlike the fixed-window [`super::RateLimiter`], this limiter never resets
/// on a clock boundary: a call at `now_ms` is counted while
/// `now_ms - timestamp <= window_ms`. The inclusive upper bound is deliberate
/// so boundary behaviour differs observably from the fixed-window variant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlidingWindowLimiter {
    limit: u32,
    window_ms: u64,
    timestamps: BTreeMap<String, VecDeque<u64>>,
}

impl SlidingWindowLimiter {
    /// Creates a limiter admitting `limit` calls per trailing `window_ms`.
    ///
    /// A zero `limit` denies every call without changing the ledger.
    #[must_use]
    pub fn new(limit: u32, window_ms: u64) -> Self {
        Self { limit, window_ms, timestamps: BTreeMap::new() }
    }

    /// Returns the number of retained timestamps for `key` at `now_ms`.
    #[must_use]
    pub fn active_count(&self, key: &str, now_ms: u64) -> u32 {
        self.timestamps.get(key).map_or(0, |seen| {
            let count = seen.iter().filter(|&&ts| now_ms.saturating_sub(ts) <= self.window_ms).count();
            u32::try_from(count).unwrap_or(u32::MAX)
        })
    }

    /// Returns the remaining permits for `key` at `now_ms` without consuming.
    #[must_use]
    pub fn remaining(&self, key: &str, now_ms: u64) -> u32 {
        self.limit.saturating_sub(self.active_count(key, now_ms))
    }

    /// Checks and consumes one permit for `key` at `now_ms`.
    ///
    /// # Errors
    ///
    /// Returns [`ResilienceError::RateLimited`] when the trailing window is full.
    pub fn check_and_consume(&mut self, key: &str, now_ms: u64) -> Result<u32, ResilienceError> {
        let seen = self.timestamps.entry(String::from(key)).or_default();
        seen.retain(|&ts| now_ms.saturating_sub(ts) <= self.window_ms);
        let used = u32::try_from(seen.len()).unwrap_or(u32::MAX);
        if used >= self.limit {
            return Err(ResilienceError::RateLimited);
        }
        seen.push_back(now_ms);
        Ok(self.limit - used - 1)
    }

    /// Drops the whole timestamp ledger for `key`.
    pub fn reset(&mut self, key: &str) {
        let _ = self.timestamps.remove(key);
    }
}

#[cfg(test)]
mod tests {
    use super::SlidingWindowLimiter;
    use crate::quota::RateLimiter;

    #[test]
    fn sliding_window_denies_at_exact_boundary_where_fixed_window_resets() {
        let mut sliding = SlidingWindowLimiter::new(2, 1_000);
        let mut fixed = RateLimiter::new(2, 1_000);

        assert_eq!(sliding.check_and_consume("api", 0), Ok(1));
        assert_eq!(sliding.check_and_consume("api", 900), Ok(0));
        assert_eq!(fixed.check_and_consume("api", 0), Ok(1));
        assert_eq!(fixed.check_and_consume("api", 900), Ok(0));

        assert_eq!(fixed.check_and_consume("api", 1_000), Ok(1));
        assert!(sliding.check_and_consume("api", 1_000).is_err(), "trailing window still holds the call at zero");
        assert_eq!(sliding.remaining("api", 1_000), 0);
        assert_eq!(sliding.check_and_consume("api", 1_001), Ok(0));
        assert_eq!(sliding.check_and_consume("other", 1_001), Ok(1));
        sliding.reset("api");
        assert_eq!(sliding.remaining("api", 1_001), 2);
    }
}
