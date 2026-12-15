//! Zero-dependency `#![no_std]` Bloom filter for cache-penetration protection.

use alloc::vec;
use alloc::vec::Vec;

const DEFAULT_HASHES: usize = 14;

/// Compact bitset Bloom filter using double hashing over `FNV-1a` and `SplitMix64`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BloomFilter {
    bits: usize,
    hashes: usize,
    words: Vec<u64>,
}

impl BloomFilter {
    /// Creates a Bloom filter sized to at least `bits` bits (minimum 64) with 14 hash probes.
    #[must_use]
    pub fn new(bits: usize) -> Self {
        Self::with_hashes(bits, DEFAULT_HASHES)
    }

    /// Creates a Bloom filter with an explicit probe count `hashes` (clamped to `>= 1`).
    #[must_use]
    pub fn with_hashes(bits: usize, hashes: usize) -> Self {
        let clamped_bits = bits.max(64);
        let words_len = clamped_bits.div_ceil(64);
        Self {
            bits: words_len.saturating_mul(64),
            hashes: hashes.max(1),
            words: vec![0_u64; words_len],
        }
    }

    /// Returns the total bit capacity of the filter.
    #[must_use]
    pub const fn bit_capacity(&self) -> usize {
        self.bits
    }

    /// Inserts `item` into the filter.
    pub fn insert(&mut self, item: &[u8]) {
        let (h1, h2) = dual_hash(item);
        let m = u64::try_from(self.bits).unwrap_or(u64::MAX);
        for i in 0..self.hashes {
            let idx = probe_index(h1, h2, i, m);
            let word = idx / 64;
            let bit = idx % 64;
            if let Some(slot) = self.words.get_mut(word) {
                *slot |= 1_u64 << bit;
            }
        }
    }

    /// Returns `true` if `item` may be present, or `false` if definitely absent.
    #[must_use]
    pub fn contains(&self, item: &[u8]) -> bool {
        let (h1, h2) = dual_hash(item);
        let m = u64::try_from(self.bits).unwrap_or(u64::MAX);
        for i in 0..self.hashes {
            let idx = probe_index(h1, h2, i, m);
            let word = idx / 64;
            let bit = idx % 64;
            let set = self
                .words
                .get(word)
                .is_some_and(|slot| (*slot & (1_u64 << bit)) != 0);
            if !set {
                return false;
            }
        }
        true
    }

    /// Clears every bit in the filter.
    pub fn clear(&mut self) {
        self.words.fill(0);
    }
}

fn probe_index(h1: u64, h2: u64, i: usize, m: u64) -> usize {
    let step = u64::try_from(i).unwrap_or(0).wrapping_mul(h2);
    let combined = h1.wrapping_add(step);
    usize::try_from(combined % m).unwrap_or(0)
}

fn dual_hash(data: &[u8]) -> (u64, u64) {
    let mut fnv: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in data {
        fnv ^= u64::from(b);
        fnv = fnv.wrapping_mul(0x0100_0000_01b3);
    }
    let h2 = splitmix64(fnv ^ 0x9e37_79b9_7f4a_7c15) | 1;
    (fnv, h2)
}

const fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[cfg(test)]
mod tests {
    use super::BloomFilter;

    #[test]
    fn bloom_filter_tracks_inserted_keys_with_zero_false_negatives() {
        let mut filter = BloomFilter::new(2048);
        for i in 0_u32..100 {
            filter.insert(&i.to_le_bytes());
        }
        for i in 0_u32..100 {
            assert!(filter.contains(&i.to_le_bytes()));
        }
        let mut fp = 0_u32;
        for i in 1000_u32..1200 {
            if filter.contains(&i.to_le_bytes()) {
                fp += 1;
            }
        }
        assert!(fp < 5, "unexpected false positive count: {fp}");
        filter.clear();
        assert!(!filter.contains(&0_u32.to_le_bytes()));
    }
}
