//! Wall-clock-aligned fixed-window limiting (epoch-aligned windows).

use alloc::collections::BTreeMap;
use alloc::string::String;

use crate::error::ResilienceError;

/// Wall-clock-aligned fixed-window limiter (windows are `floor(now / period)`).
///
/// Unlike [`RateLimiter`](crate::quota::RateLimiter), whose window anchors at each key's first call,
/// windows here roll over on epoch boundaries, so a daily quota resets at
/// midnight rather than one period after the first hit. Every attempt
/// increments the counter (including rejected ones), matching the counted
/// semantics of aligned period limiters: hammering an exhausted quota does
/// not extend the window, it only keeps the count saturated until rollover.
#[derive(Debug, Clone)]
pub struct AlignedPeriodLimiter {
    limit: u32,
    period_ms: u64,
    buckets: BTreeMap<String, (u64, u32)>,
}

impl AlignedPeriodLimiter {
    /// Creates an aligned limiter allowing `limit` attempts per `period_ms`
    /// (a zero period is clamped to 1 ms so window math stays total).
    #[must_use]
    pub fn new(limit: u32, period_ms: u64) -> Self {
        Self { limit, period_ms: if period_ms == 0 { 1 } else { period_ms }, buckets: BTreeMap::new() }
    }

    /// Returns the per-window attempt limit.
    #[must_use]
    pub const fn limit(&self) -> u32 { self.limit }

    /// Returns the aligned window length in milliseconds.
    #[must_use]
    pub const fn period_ms(&self) -> u64 { self.period_ms }

    /// Returns the epoch-aligned window index containing `now_ms`.
    #[must_use]
    pub const fn window_index(&self, now_ms: u64) -> u64 { now_ms / self.period_ms }

    /// Counts one attempt for `key` at `now_ms`, succeeding within the quota.
    ///
    /// # Errors
    ///
    /// Returns [`ResilienceError::RateLimited`] when the aligned window
    /// quota is already exhausted (the attempt is still counted).
    pub fn check_and_consume(&mut self, key: &str, now_ms: u64) -> Result<u32, ResilienceError> {
        let window = self.window_index(now_ms);
        let entry = match self.buckets.get_mut(key) {
            Some(entry) => entry,
            None => self.buckets.entry(String::from(key)).or_insert((window, 0)),
        };
        if entry.0 != window {
            *entry = (window, 0);
        }
        entry.1 = entry.1.saturating_add(1);
        if entry.1 > self.limit {
            return Err(ResilienceError::RateLimited);
        }
        Ok(self.limit - entry.1)
    }

    /// Returns remaining attempts for `key` in the window containing `now_ms`.
    #[must_use]
    pub fn remaining(&self, key: &str, now_ms: u64) -> u32 {
        match self.buckets.get(key) {
            Some((window, used)) if *window == self.window_index(now_ms) => self.limit.saturating_sub(*used),
            _ => self.limit,
        }
    }

    /// Returns milliseconds until the aligned window containing `now_ms` rolls over.
    #[must_use]
    pub fn window_resets_in_ms(&self, now_ms: u64) -> u64 { self.period_ms - (now_ms % self.period_ms) }

    /// Drops the whole bucket for `key`.
    pub fn reset(&mut self, key: &str) { let _ = self.buckets.remove(key); }
}
