//! Deterministic zero-dependency property-testing PRNG, shrinker, and synthetic clock.

use core::cell::Cell;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};

#[cfg(feature = "alloc")]
#[path = "test_util_coverage.rs"]
mod test_util_coverage;
#[cfg(feature = "alloc")]
#[path = "test_util_diff.rs"]
mod test_util_diff;
#[cfg(feature = "alloc")]
#[path = "test_util_schedule.rs"]
mod test_util_schedule;
#[cfg(feature = "alloc")]
#[path = "test_util_shrink.rs"]
mod test_util_shrink;
#[cfg(feature = "alloc")]
#[path = "test_util_tape.rs"]
mod test_util_tape;

#[cfg(feature = "alloc")]
pub use test_util_coverage::{
    BranchObligation, CheckOutcome, CoverageTracker, CoverageViolation, OpSelector,
};
#[cfg(feature = "alloc")]
pub use test_util_diff::{
    DiffConfig, DiffVerdict, InconclusiveCause, MutantCheck, assert_mutation_suite,
    evaluate_mutant, run_differential,
};
#[cfg(feature = "alloc")]
pub use test_util_schedule::{
    ExecutionTrace, ExplorationVerdict, ExplorerLimits, ResourceOp, TraceOutcome, WorkerEvent,
    forced_switches, search_conflict_pruned, search_exhaustive, trim_interleaving,
};
#[cfg(feature = "alloc")]
pub use test_util_shrink::{MinimizationReport, ProbeOutcome, SequenceMinimizer};
#[cfg(feature = "alloc")]
pub use test_util_tape::{
    ChoiceStream, FailureTag, SeedArtifact, SeedArtifactError, SegmentMark, SequenceMismatch,
    StreamBehavior,
};

use alloc::string::String;
use alloc::vec::Vec;

use crate::context::{Clock, EntropySource, MonotonicClockPort, PortableAtomicU64};
use crate::types::{Decimal, Timestamp, Uuid};

/// `SplitMix64` state-seeding generator.
#[derive(Debug, Clone)]
#[expect(missing_copy_implementations, reason = "PRNG state should not be implicitly copied")]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
 /// Creates a new [`SplitMix64`] seeded with `seed`.
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

 /// Advances the generator and returns the next `u64`.
    pub const fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

/// Deterministic `Xoshiro256**` PRNG for property-based testing.
#[derive(Debug, Clone)]
#[expect(missing_copy_implementations, reason = "PRNG state should not be implicitly copied")]
pub struct Xoshiro256StarStar {
    s: [u64; 4],
}

impl Xoshiro256StarStar {
 /// Initializes from a 64-bit seed via [`SplitMix64`].
    pub const fn from_seed(seed: u64) -> Self {
        let mut sm = SplitMix64::new(seed);
        let s0 = sm.next_u64();
        let s1 = sm.next_u64();
        let s2 = sm.next_u64();
        let s3 = sm.next_u64();
 // Ensure non-zero state if all four words happen to be 0.
        let s0 = if s0 == 0 && s1 == 0 && s2 == 0 && s3 == 0 {
            1
        } else {
            s0
        };
        Self {
            s: [s0, s1, s2, s3],
        }
    }

 /// Initializes from `ORION_PROP_SEED` when `std` is enabled, or `default_seed` otherwise.
    pub fn from_env_or_default(default_seed: u64) -> Self {
        #[cfg(feature = "std")]
        if let Ok(raw) = std::env::var("ORION_PROP_SEED")
            && let Ok(parsed) = raw.trim().parse::<u64>()
        {
            return Self::from_seed(parsed);
        }
        Self::from_seed(default_seed)
    }

 /// Generates the next pseudo-random `u64`.
    pub const fn next_u64(&mut self) -> u64 {
        let result = self.s[1].wrapping_mul(5).rotate_left(7).wrapping_mul(9);
        let t = self.s[1] << 17;

        self.s[2] ^= self.s[0];
        self.s[3] ^= self.s[1];
        self.s[1] ^= self.s[2];
        self.s[0] ^= self.s[3];

        self.s[2] ^= t;
        self.s[3] = self.s[3].rotate_left(45);

        result
    }

 /// Generates a pseudo-random `u32`.
    pub const fn next_u32(&mut self) -> u32 {
        let bytes = self.next_u64().to_le_bytes();
        u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
    }

 /// Generates a pseudo-random `bool`.
    pub const fn next_bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }

 /// Generates a `u64` in `0..upper` (returns `0` if `upper == 0`).
    pub const fn gen_u64_below(&mut self, upper: u64) -> u64 {
        if upper == 0 {
            return 0;
        }
        self.next_u64() % upper
    }

 /// Generates an `i64` in the inclusive range `min..=max`.
    pub const fn gen_range_i64(&mut self, min: i64, max: i64) -> i64 {
        if min >= max {
            return min;
        }
        let span = max.abs_diff(min);
        if span == u64::MAX {
            return i64::from_le_bytes(self.next_u64().to_le_bytes());
        }
        let offset = self.next_u64() % (span + 1);
        min.saturating_add_unsigned(offset)
    }

 /// Fills `dest` with deterministic pseudo-random bytes using `.to_le_bytes`.
    pub fn fill_bytes_le(&mut self, dest: &mut [u8]) {
        for chunk in dest.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
    }

 /// Generates an ASCII alphanumeric string of length `len`.
    pub fn next_alphanumeric(&mut self, len: usize) -> String {
        const CHARS: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
        let mut out = String::with_capacity(len);
        for _ in 0..len {
            let idx = usize::try_from(self.next_u64() % 62).unwrap_or(0);
            out.push(char::from(CHARS[idx]));
        }
        out
    }

 /// Generates a deterministic RFC 9562 v4 [`Uuid`].
    pub fn next_uuid_v4(&mut self) -> Uuid {
        let mut bytes = [0_u8; 16];
        self.fill_bytes_le(&mut bytes);
        Uuid::new_v4_from_entropy(bytes)
    }

 /// Generates a deterministic [`Timestamp`] in `1970..=2100`.
    pub fn next_timestamp(&mut self) -> Timestamp {
        let secs = self.gen_range_i64(0, 4_102_444_800);
        let nanos = self.next_u32() % 1_000_000_000;
        Timestamp::new(secs, nanos).unwrap_or(Timestamp::UNIX_EPOCH)
    }

 /// Generates a deterministic [`Decimal`] within `scale <= 18`.
    pub fn next_decimal(&mut self) -> Decimal {
        let scale = u8::try_from(self.next_u64() % 19).unwrap_or(0);
        let mantissa = i128::from(self.gen_range_i64(-1_000_000_000_000, 1_000_000_000_000));
        Decimal::new(mantissa, scale).unwrap_or(Decimal::ZERO)
    }
}

impl EntropySource for Xoshiro256StarStar {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.fill_bytes_le(dest);
    }
}

/// Deterministic shrinker for minimizing failing property-test inputs.
#[derive(Debug, Clone, Copy, Default)]
pub struct Shrinker;

impl Shrinker {
 /// Produces candidate smaller `u64` values converging toward `0`.
    pub fn shrink_u64(value: u64) -> Vec<u64> {
        let mut candidates = Vec::new();
        if value == 0 {
            return candidates;
        }
        candidates.push(0);
        let mut cur = value / 2;
        while cur > 0 {
            candidates.push(cur);
            cur /= 2;
        }
        if value > 1 {
            candidates.push(value - 1);
        }
        candidates
    }

 /// Produces candidate smaller `i64` values converging toward `0`.
    pub fn shrink_i64(value: i64) -> Vec<i64> {
        let mut candidates = Vec::new();
        if value == 0 {
            return candidates;
        }
        candidates.push(0);
        if value < 0 {
            candidates.push(value.saturating_neg());
        }
        let mut cur = value / 2;
        while cur != 0 {
            candidates.push(cur);
            cur /= 2;
        }
        candidates
    }

 /// Produces candidate shorter byte slices for minimizing failing payloads.
    pub fn shrink_bytes(input: &[u8]) -> Vec<Vec<u8>> {
        let mut candidates = Vec::new();
        if input.is_empty() {
            return candidates;
        }
        candidates.push(Vec::new());
        let mid = input.len() / 2;
        if mid > 0 {
            candidates.push(input[..mid].to_vec());
            candidates.push(input[mid..].to_vec());
        }
        if input.len() > 1 {
            candidates.push(input[..input.len() - 1].to_vec());
        }
        candidates
    }
}

/// Deterministic `no_std` synthetic clock backed by `Cell<u64>`.
#[derive(Debug)]
pub struct SyntheticClock {
    millis: Cell<u64>,
}

impl SyntheticClock {
 /// Creates a new clock initialized to `initial_millis`.
    pub const fn new(initial_millis: u64) -> Self {
        Self {
            millis: Cell::new(initial_millis),
        }
    }

 /// Advances the clock by `delta_ms` milliseconds.
    pub fn advance_ms(&self, delta_ms: u64) {
        self.millis.set(self.millis.get().saturating_add(delta_ms));
    }

 /// Sets the current clock time in milliseconds.
    pub fn set_ms(&self, millis: u64) {
        self.millis.set(millis);
    }

 /// Returns the current clock time in milliseconds.
    pub fn get_ms(&self) -> u64 {
        self.millis.get()
    }
}

impl Clock for SyntheticClock {
    fn now(&self) -> Timestamp {
        let ms = i64::try_from(self.millis.get()).unwrap_or(i64::MAX);
        Timestamp::from_unix_millis(ms)
    }
}

impl MonotonicClockPort for SyntheticClock {
    fn now_ms(&self) -> u64 {
        self.millis.get()
    }
}

/// Thread-safe deterministic monotonic clock for `Send + Sync` ports.
#[derive(Debug)]
pub struct AtomicClock {
    millis: PortableAtomicU64,
}

impl AtomicClock {
    /// Creates a clock initialized to `initial_millis`.
    pub const fn new(initial_millis: u64) -> Self {
        Self {
            millis: PortableAtomicU64::new(initial_millis),
        }
    }

    /// Advances the clock by `delta_ms` without moving it backwards.
    pub fn advance_ms(&self, delta_ms: u64) {
        let current = self.millis.load();
        self.millis.store(current.saturating_add(delta_ms));
    }
}

impl MonotonicClockPort for AtomicClock {
    fn now_ms(&self) -> u64 {
        self.millis.load()
    }
}

/// Future that stays pending for a fixed number of polls, then yields its value.
///
/// Lets tests drop a future at an exact suspension point and observe the
/// state left behind, for example whether a sink marked itself begun before
/// its inner `begin` completed.
///
/// # Examples
///
/// ```
/// use core::pin::pin;
/// use core::task::{Context, Poll, Waker};
/// use orion_contracts::test_util::CancelAtPoll;
///
/// let mut fut = pin!(CancelAtPoll::new(7_u8, 1));
/// let waker = Waker::noop();
/// let mut cx = Context::from_waker(waker);
/// assert!(fut.as_mut().poll(&mut cx).is_pending());
/// assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Ready(7)));
/// ```
#[derive(Debug)]
pub struct CancelAtPoll<T> {
    value: Option<T>,
    pending_polls: u32,
}

impl<T> CancelAtPoll<T> {
    /// Creates a future pending for `pending_polls` polls, then ready with `value`.
    #[must_use]
    pub const fn new(value: T, pending_polls: u32) -> Self {
        Self {
            value: Some(value),
            pending_polls,
        }
    }
}

impl<T: Unpin> Future for CancelAtPoll<T> {
    type Output = T;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<T> {
        if self.pending_polls > 0 {
            self.pending_polls -= 1;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        Poll::Ready(
            self.value
                .take()
                .expect("CancelAtPoll polled after completion"),
        )
    }
}
