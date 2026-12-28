//! Pure `#![no_std]+alloc` probabilistic sketches: Cuckoo filter, `HyperLogLog`,
//! Count-Min sketch, and KLL streaming quantile sketch.

pub mod count_min;
pub mod cuckoo;
pub mod hll;
pub mod kll;
pub(crate) mod math;

pub use count_min::CountMinSketch;
pub use cuckoo::CuckooFilter;
pub use hll::HyperLogLog;
pub use kll::KllSketch;

/// Error returned by probabilistic sketch operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SketchError {
    /// Invalid sizing or accuracy parameter.
    InvalidParam,
    /// Two sketches have incompatible dimensions or seeds for merging.
    IncompatibleMerge,
    /// Bounded filter could not place an item after maximum evictions.
    FilterFull,
    /// Malformed or truncated wire representation.
    MalformedWire,
}

impl core::fmt::Display for SketchError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidParam => f.write_str("invalid sketch parameter"),
            Self::IncompatibleMerge => f.write_str("sketches are incompatible for merging"),
            Self::FilterFull => f.write_str("bounded probabilistic filter is full"),
            Self::MalformedWire => f.write_str("malformed sketch wire encoding"),
        }
    }
}

impl core::error::Error for SketchError {}

/// Deterministic seeded 64-bit hash mixer shared across sketches (`no_std`).
#[must_use]
pub(crate) fn mix_bytes(seed: u64, data: &[u8]) -> u64 {
    let mut h = seed ^ 0x9E37_79B9_7F4A_7C15;
    for &byte in data {
        h ^= u64::from(byte);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    splitmix64(h)
}

#[must_use]
pub(crate) const fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}
