//! Bulkhead concurrency caps, load shedding, timeout classes, retry policies, and fallbacks.
//!
//! `Bulkhead`/`BulkheadPermit` require shared ownership (`Arc`) and are only
//! available where `target_has_atomic = "ptr"` holds. Atom-less targets keep
//! the pure `core` policies (`LoadShedder`, `TimeoutPolicy`, `RetryPolicy`).

#[cfg(target_has_atomic = "ptr")]
use alloc::sync::Arc;
#[cfg(target_has_atomic = "ptr")]
use core::fmt;

use crate::error::ResilienceError;

#[cfg(target_has_atomic = "ptr")]
use core::sync::atomic::{AtomicUsize, Ordering};

#[cfg(target_has_atomic = "ptr")]
#[derive(Debug)]
struct Counter(AtomicUsize);

#[cfg(target_has_atomic = "ptr")]
impl Counter {
    const fn new() -> Self {
        Self(AtomicUsize::new(0))
    }

    fn current(&self) -> usize {
        self.0.load(Ordering::Acquire)
    }

    fn try_increment(&self, limit: usize) -> bool {
        let mut cur = self.0.load(Ordering::Acquire);
        loop {
            if cur >= limit {
                return false;
            }
            match self.0.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    fn decrement(&self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}

/// Concurrent execution bulkhead with RAII [`BulkheadPermit`] release on drop.
///
/// Requires `target_has_atomic = "ptr"` (shared `Arc` ownership). Atom-less
/// targets use [`LoadShedder`] instead, which needs no shared state.
///
/// # Examples
///
/// ```
/// use orion_resilience::Bulkhead;
///
/// let bulkhead = Bulkhead::new(1);
/// let _permit = bulkhead.try_acquire().expect("first slot");
/// assert!(bulkhead.try_acquire().is_err());
/// ```
#[cfg(target_has_atomic = "ptr")]
#[derive(Debug, Clone)]
pub struct Bulkhead {
    max_concurrent: usize,
    in_flight: Arc<Counter>,
}

#[cfg(target_has_atomic = "ptr")]
impl Bulkhead {
    /// Creates a [`Bulkhead`] allowing at most `max_concurrent` active permits.
    pub fn new(max_concurrent: usize) -> Self {
        Self {
            max_concurrent,
            in_flight: Arc::new(Counter::new()),
        }
    }

    /// Returns the number of currently held permits.
    pub fn active(&self) -> usize {
        self.in_flight.current()
    }

    /// Attempts to acquire a concurrency permit without blocking.
    ///
    /// # Errors
    ///
    /// Returns [`ResilienceError::BulkheadFull`] if `max_concurrent` permits are already active.
    pub fn try_acquire(&self) -> Result<BulkheadPermit, ResilienceError> {
        if self.in_flight.try_increment(self.max_concurrent) {
            Ok(BulkheadPermit {
                in_flight: Arc::clone(&self.in_flight),
            })
        } else {
            Err(ResilienceError::BulkheadFull)
        }
    }
}

/// RAII permit releasing a [`Bulkhead`] slot on [`Drop`].
#[cfg(target_has_atomic = "ptr")]
pub struct BulkheadPermit {
    in_flight: Arc<Counter>,
}

#[cfg(target_has_atomic = "ptr")]
impl Drop for BulkheadPermit {
    fn drop(&mut self) {
        self.in_flight.decrement();
    }
}

#[cfg(target_has_atomic = "ptr")]
impl fmt::Debug for BulkheadPermit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BulkheadPermit")
            .field("active", &self.in_flight.current())
            .finish()
    }
}

/// Fixed-cap load shedder rejecting excess in-flight load above `max_in_flight`
/// (static cap until reconstructed; no dynamic policy is claimed here).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoadShedder {
    max_in_flight: usize,
}

impl LoadShedder {
    /// Creates a [`LoadShedder`] capping concurrent load at `max_in_flight`.
    pub const fn new(max_in_flight: usize) -> Self {
        Self { max_in_flight }
    }

    /// Returns `Ok(())` if `current_in_flight < max_in_flight`, otherwise [`ResilienceError::BulkheadFull`].
    ///
    /// # Errors
    ///
    /// Returns [`ResilienceError::BulkheadFull`] when saturated.
    pub const fn admit(&self, current_in_flight: usize) -> Result<(), ResilienceError> {
        if current_in_flight >= self.max_in_flight {
            Err(ResilienceError::BulkheadFull)
        } else {
            Ok(())
        }
    }
}

/// Latency budget classification for operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TimeoutClass {
    /// Fast cache or in-memory lookup (`500 ms` default).
    Fast,
    /// Standard RPC or database query (`5_000 ms` default).
    Standard,
    /// Long-running batch or streaming operation (`30_000 ms` default).
    Batch,
    /// Background reconciliation without an interactive deadline (`120_000 ms` default).
    Long,
    /// Explicit custom deadline in milliseconds.
    CustomMs(u64),
}

/// Timeout budget policy mapping [`TimeoutClass`] to milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeoutPolicy {
    /// Fast class budget in milliseconds.
    pub fast_ms: u64,
    /// Standard class budget in milliseconds.
    pub standard_ms: u64,
    /// Batch class budget in milliseconds.
    pub batch_ms: u64,
    /// Long class budget in milliseconds.
    pub long_ms: u64,
}

impl Default for TimeoutPolicy {
    fn default() -> Self {
        Self {
            fast_ms: 500,
            standard_ms: 5_000,
            batch_ms: 30_000,
            long_ms: 120_000,
        }
    }
}

impl TimeoutPolicy {
    /// Resolves the effective timeout in milliseconds for `class`.
    pub const fn budget_ms(&self, class: TimeoutClass) -> u64 {
        match class {
            TimeoutClass::Fast => self.fast_ms,
            TimeoutClass::Standard => self.standard_ms,
            TimeoutClass::Batch => self.batch_ms,
            TimeoutClass::Long => self.long_ms,
            TimeoutClass::CustomMs(ms) => ms,
        }
    }
}

/// Bounded exponential backoff retry policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPolicy {
    /// Maximum retry attempts after the initial try.
    pub max_retries: u32,
    /// Starting retry delay, in milliseconds.
    pub base_delay_ms: u64,
    /// Maximum capped delay in milliseconds.
    pub max_delay_ms: u64,
    /// Growth multiplier in basis points (`20_000` doubles per attempt,
    /// the historical default; `10_000` keeps the delay constant).
    /// Zero leaves the value unchanged when set through
    /// [`Self::with_multiplier_bps`].
    pub multiplier_bps: u32,
    /// Symmetric jitter bound as a percent of the computed delay
    /// (`0` disables jitter, values above 100 saturate at 100).
    pub jitter_percent: u32,
}

impl RetryPolicy {
    /// Creates a [`RetryPolicy`] with explicit retry count and delay bounds.
    pub const fn new(max_retries: u32, base_delay_ms: u64, max_delay_ms: u64) -> Self {
        Self {
            max_retries,
            base_delay_ms,
            max_delay_ms,
            multiplier_bps: 20_000,
            jitter_percent: 0,
        }
    }

    /// Sets the growth multiplier in basis points (`0` is ignored).
    #[must_use]
    pub const fn with_multiplier_bps(mut self, multiplier_bps: u32) -> Self {
        if multiplier_bps != 0 {
            self.multiplier_bps = multiplier_bps;
        }
        self
    }

    /// Sets the symmetric jitter bound as a percent (saturates at 100).
    #[must_use]
    pub const fn with_jitter_percent(mut self, jitter_percent: u32) -> Self {
        self.jitter_percent = if jitter_percent > 100 { 100 } else { jitter_percent };
        self
    }

    /// Computes the delay for zero-based `attempt`, or `None` if `attempt >= max_retries`.
    #[expect(clippy::as_conversions, reason = "const fn arithmetic; widening casts are lossless and the narrowing cast is capped above")]
    #[expect(clippy::cast_possible_truncation, reason = "value is already capped at max_delay_ms (u64) before narrowing")]
    pub const fn delay_for_attempt(&self, attempt: u32) -> Option<u64> {
        if attempt >= self.max_retries {
            return None;
        }
        let factor = if self.multiplier_bps == 0 { 20_000 } else { self.multiplier_bps };
        let mut scaled = self.base_delay_ms as u128;
        let steps = if attempt > 63 { 63 } else { attempt };
        let mut step = 0_u32;
        while step < steps {
            scaled = scaled * factor as u128 / 10_000;
            if scaled > self.max_delay_ms as u128 {
                return Some(self.max_delay_ms);
            }
            step += 1;
        }
        if scaled > self.max_delay_ms as u128 {
            Some(self.max_delay_ms)
        } else {
            Some(scaled as u64)
        }
    }

    /// Computes the delay for `attempt` with symmetric jitter derived
    /// from `entropy` (clamped to the same cap afterwards), or `None`
    /// when `attempt >= max_retries`. With jitter disabled this is
    /// exactly [`Self::delay_for_attempt`].
    pub fn delay_for_attempt_with_entropy(&self, attempt: u32, entropy: u64) -> Option<u64> {
        let base = self.delay_for_attempt(attempt)?;
        let percent = u64::from(self.jitter_percent.min(100));
        if percent == 0 || base == 0 {
            return Some(base);
        }
        let delta = u64::try_from((u128::from(base) * u128::from(percent)) / 100).unwrap_or(u64::MAX).min(base);
        let span = 2 * delta + 1;
        let swing = i128::from(entropy % span) - i128::from(delta);
        let jittered = i128::from(base).saturating_add(swing).clamp(0, i128::from(self.max_delay_ms));
        Some(u64::try_from(jittered).unwrap_or(u64::MAX).min(self.max_delay_ms))
    }
}

/// Executes `primary`, invoking `fallback` only if `primary` returns `Err`.
///
/// # Errors
///
/// Returns the error from `fallback` if both `primary` and `fallback` fail.
pub fn with_fallback<T, E, FPrimary, FFallback>(primary: FPrimary, fallback: FFallback) -> Result<T, E>
where
    FPrimary: FnOnce() -> Result<T, E>,
    FFallback: FnOnce(E) -> Result<T, E>,
{
    match primary() {
        Ok(val) => Ok(val),
        Err(err) => fallback(err),
    }
}
