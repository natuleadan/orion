//! Deterministic clock and entropy state owned by `TestHarness`.
//!
//! Both states implement the shared `Clock` and `EntropySource` ports, so a
//! harness can advance time and draw bytes without sleeping or reading entropy
//! from the host.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use orion_contracts::{AsyncTimerPort, BoxFuture, Clock, EntropySource, MonotonicClockPort, Timestamp};

use super::TestHarness;

/// Synthetic millisecond clock with an explicitly advanced offset.
#[derive(Debug, Clone)]
pub struct HarnessClock {
    base_ms: i64,
    advanced_ms: Arc<AtomicU64>,
}

impl HarnessClock {
    /// Creates a clock starting at `base_ms` with no advanced offset.
    #[must_use]
    pub fn new(base_ms: i64) -> Self {
        Self {
            base_ms,
            advanced_ms: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Returns the current millisecond value including all advances.
    #[must_use]
    pub fn now_ms(&self) -> i64 {
        let advanced = u64_to_i64(self.advanced_ms.load(Ordering::Relaxed));
        self.base_ms.saturating_add(advanced)
    }

    /// Advances the clock by `delta_ms`, visible to every shared handle.
    pub fn advance(&self, delta_ms: u64) {
        let _previous = self.advanced_ms.fetch_add(delta_ms, Ordering::Relaxed);
    }
}

impl Clock for HarnessClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_unix_millis(self.now_ms())
    }

    fn now_millis(&self) -> i64 {
        self.now_ms()
    }
}

impl MonotonicClockPort for ManualTimerPort {
    fn now_ms(&self) -> u64 {
        u64::try_from(self.clock.now_ms()).unwrap_or(0)
    }
}

/// Deterministic [`AsyncTimerPort`] and [`MonotonicClockPort`] backed by [`HarnessClock`].
#[derive(Debug, Clone)]
pub struct ManualTimerPort {
    clock: HarnessClock,
}

impl ManualTimerPort {
    /// Creates a manual timer backed by `clock`.
    #[must_use]
    pub const fn new(clock: HarnessClock) -> Self {
        Self { clock }
    }

    /// Returns a reference to the backing [`HarnessClock`].
    #[must_use]
    pub const fn clock(&self) -> &HarnessClock {
        &self.clock
    }
}

impl AsyncTimerPort for ManualTimerPort {
    fn sleep_ms(&self, duration_ms: u64) -> BoxFuture<'_, ()> {
        let clock = self.clock.clone();
        Box::pin(async move {
            clock.advance(duration_ms);
        })
    }
}

fn u64_to_i64(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

/// Reproducible `SplitMix64` byte source seeded from a contract port.
#[derive(Debug, Clone, Copy)]
pub struct HarnessEntropy {
    state: u64,
}

impl HarnessEntropy {
    /// Creates a source with the given raw seed.
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// Returns the next deterministic 64-bit word.
    #[must_use]
    pub fn next_word(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut word = self.state;
        word = (word ^ (word >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        word = (word ^ (word >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        word ^ (word >> 31)
    }
}

impl EntropySource for HarnessEntropy {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for chunk in dest.chunks_mut(8) {
            let bytes = self.next_word().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
    }
}

impl TestHarness {
    /// Installs a clock seeded from an existing [`Clock`] implementation.
    ///
    /// The harness keeps a synthetic copy, so advancing it never touches the
    /// supplied clock or the host clock.
    #[must_use]
    pub fn with_clock(mut self, clock: &dyn Clock) -> Self {
        self.clock = HarnessClock::new(clock.now_millis());
        self
    }

    /// Installs an entropy source seeded from an existing [`EntropySource`].
    #[must_use]
    pub fn with_entropy(mut self, entropy: &mut dyn EntropySource) -> Self {
        let mut seed = [0_u8; 8];
        entropy.fill_bytes(&mut seed);
        self.entropy = HarnessEntropy::new(u64::from_le_bytes(seed));
        self
    }

    /// Returns the current deterministic time in milliseconds.
    #[must_use]
    pub fn now_ms(&self) -> i64 {
        self.clock.now_ms()
    }

    /// Advances synthetic time by `delta_ms` without waiting.
    pub fn advance_ms(&mut self, delta_ms: u64) {
        self.clock.advance(delta_ms);
    }

    /// Fills `dest` with the next bytes from the harness entropy stream.
    pub fn fill_entropy(&mut self, dest: &mut [u8]) {
        self.entropy.fill_bytes(dest);
    }

    /// Returns the next deterministic 64-bit entropy word.
    #[must_use]
    pub fn entropy_word(&mut self) -> u64 {
        self.entropy.next_word()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn harness_clock_advances_without_host_wait() {
        let source = HarnessClock::new(10_000);
        let mut harness = TestHarness::new().with_clock(&source);
        assert_eq!(harness.now_ms(), 10_000);
        assert_eq!(harness.clock.now().to_unix_millis().expect("timestamp"), 10_000);
        harness.advance_ms(250);
        harness.advance_ms(750);
        assert_eq!(harness.now_ms(), 11_000);
        assert_eq!(source.now_ms(), 10_000, "source clock is not mutated");

        let neg = ManualTimerPort::new(HarnessClock::new(-50));
        assert_eq!(MonotonicClockPort::now_ms(&neg), 0, "negative base saturates to 0");
        let timer = ManualTimerPort::new(HarnessClock::new(100));
        let rt = tokio::runtime::Builder::new_current_thread().build().expect("rt");
        rt.block_on(timer.sleep_ms(250));
        assert_eq!(timer.clock().now_ms(), 350);
        assert_eq!(MonotonicClockPort::now_ms(&timer), 350);
    }

    #[test]
    fn harness_entropy_is_seeded_through_the_contract_port() {
        let mut first = HarnessEntropy::new(7);
        let mut second = HarnessEntropy::new(7);
        let one = TestHarness::new().with_entropy(&mut first);
        let two = TestHarness::new().with_entropy(&mut second);
        let mut one_bytes = [0_u8; 24];
        let mut two_bytes = [0_u8; 24];
        let mut one = one;
        let mut two = two;
        one.fill_entropy(&mut one_bytes);
        two.fill_entropy(&mut two_bytes);
        assert_eq!(one_bytes, two_bytes, "same seed gives same stream");
        assert_ne!(one_bytes, [0_u8; 24], "filler writes deterministic bytes");

        let mut third = HarnessEntropy::new(8);
        let mut other = TestHarness::new().with_entropy(&mut third);
        assert_ne!(one.entropy_word(), other.entropy_word(), "different seed diverges");
    }
}
