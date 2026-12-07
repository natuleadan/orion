//! Sovereign deterministic PRNG and minimal shrinker for property tests.

/// `SplitMix64` generator used to expand a single seed.
#[derive(Debug, Clone, Copy)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    /// Creates a generator from an explicit seed.
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// Returns the next pseudo-random word.
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut value = self.state;
        value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        value ^ (value >> 31)
    }
}

/// Xoshiro256** generator seeded deterministically through [`SplitMix64`].
#[derive(Debug, Clone, Copy)]
pub struct Xoshiro256StarStar {
    state: [u64; 4],
}

impl Xoshiro256StarStar {
    /// Creates a generator from an explicit seed.
    #[must_use]
    pub fn new(seed: u64) -> Self {
        let mut mixer = SplitMix64::new(seed);
        Self { state: [mixer.next_u64(), mixer.next_u64(), mixer.next_u64(), mixer.next_u64()] }
    }

    /// Returns the next pseudo-random word.
    pub fn next_u64(&mut self) -> u64 {
        let result = self.state[1].wrapping_mul(5).rotate_left(7).wrapping_mul(9);
        let tail = self.state[3] ^ self.state[0];
        self.state[0] = self.state[1] ^ self.state[2];
        self.state[1] = self.state[2] ^ self.state[3];
        self.state[2] = self.state[3] ^ tail;
        self.state[3] = tail.rotate_left(45) ^ (tail << 1);
        result
    }
}

/// Shrinks a failing integer witness by halving it.
#[must_use]
pub const fn shrink(value: u64) -> u64 {
    value / 2
}

/// Reads `ORION_PQ_SEED` when the `std` feature is available.
#[cfg(feature = "std")]
#[must_use]
pub fn seed_from_env(default: u64) -> u64 {
    std::env::var("ORION_PQ_SEED")
        .ok()
        .and_then(|text| text.parse::<u64>().ok())
        .unwrap_or(default)
}

/// Returns the default seed when `std` is unavailable.
#[cfg(not(feature = "std"))]
#[must_use]
pub const fn seed_from_env(default: u64) -> u64 {
    default
}
