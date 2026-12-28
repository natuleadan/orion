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

    /// Returns the number of hash probes per item.
    #[must_use]
    pub const fn hash_count(&self) -> usize {
        self.hashes
    }

    /// Returns the number of bits currently set to `1`.
    #[must_use]
    pub fn popcount(&self) -> usize {
        self.words
            .iter()
            .fold(0_usize, |acc, word| acc.saturating_add(usize::try_from(word.count_ones()).unwrap_or(0)))
    }

    /// Merges `other` into `self` via bitwise OR when dimensions and probe counts match.
    ///
    /// Returns `false` if bit capacity or hash count differ.
    pub fn merge(&mut self, other: &Self) -> bool {
        if self.bits != other.bits || self.hashes != other.hashes {
            return false;
        }
        for (dst, &src) in self.words.iter_mut().zip(other.words.iter()) {
            *dst |= src;
        }
        true
    }

    /// Intersects `other` into `self` via bitwise AND when dimensions and probe counts match.
    ///
    /// Returns `false` if bit capacity or hash count differ.
    pub fn intersect(&mut self, other: &Self) -> bool {
        if self.bits != other.bits || self.hashes != other.hashes {
            return false;
        }
        for (dst, &src) in self.words.iter_mut().zip(other.words.iter()) {
            *dst &= src;
        }
        true
    }

    /// Sizes a Bloom filter for `expected_items` and target false-positive rate `fpr` in `(0, 1)`.
    #[cfg(feature = "sketches")]
    #[must_use]
    pub fn with_fpr(expected_items: usize, fpr: f64) -> Option<Self> {
        if expected_items == 0 || !fpr.is_finite() || fpr <= 0.0 || fpr >= 1.0 {
            return None;
        }
        let ln2 = core::f64::consts::LN_2;
        let n = f64::from(u32::try_from(expected_items).unwrap_or(u32::MAX));
        let m_f = -(n * crate::sketches::math::ln_f64(fpr)) / (ln2 * ln2);
        let bits = crate::sketches::math::ceil_to_usize(m_f).max(64);
        let k_f = (f64::from(u32::try_from(bits).unwrap_or(u32::MAX)) / n) * ln2;
        let hashes = crate::sketches::math::ceil_to_usize(k_f).clamp(1, 32);
        Some(Self::with_hashes(bits, hashes))
    }
}

fn probe_index(h1: u64, h2: u64, i: usize, m: u64) -> usize {
    let step = u64::try_from(i).unwrap_or(0).wrapping_mul(h2);
    let combined = h1.wrapping_add(step);
    usize::try_from(combined % m).unwrap_or(0)
}

fn dual_hash(data: &[u8]) -> (u64, u64) {
    // 4-lane stripe mixing over 32-byte chunks keeps hashing pure-safe and
    // unlocks instruction-level parallelism on larger keys.
    const P1: u64 = 0x9e37_79b1_85eb_ca87;
    const P2: u64 = 0xc2b2_ae3d_27d4_eb4f;
    const P3: u64 = 0x1656_67b1_9e37_79f9;
    let (stripes, tail) = data.as_chunks::<32>();
    let mut h1 = if stripes.is_empty() {
        0xcbf2_9ce4_8422_2325_u64
    } else {
        let mut s0 = P1.wrapping_add(P2);
        let mut s1 = P2;
        let mut s2 = 0_u64;
        let mut s3 = 0_u64.wrapping_sub(P1);
        for block in stripes {
            let l0 = u64::from_le_bytes([block[0], block[1], block[2], block[3], block[4], block[5], block[6], block[7]]);
            let l1 = u64::from_le_bytes([block[8], block[9], block[10], block[11], block[12], block[13], block[14], block[15]]);
            let l2 = u64::from_le_bytes([block[16], block[17], block[18], block[19], block[20], block[21], block[22], block[23]]);
            let l3 = u64::from_le_bytes([block[24], block[25], block[26], block[27], block[28], block[29], block[30], block[31]]);
            s0 = s0.wrapping_add(l0.wrapping_mul(P2)).rotate_left(31).wrapping_mul(P1);
            s1 = s1.wrapping_add(l1.wrapping_mul(P2)).rotate_left(31).wrapping_mul(P1);
            s2 = s2.wrapping_add(l2.wrapping_mul(P2)).rotate_left(31).wrapping_mul(P1);
            s3 = s3.wrapping_add(l3.wrapping_mul(P2)).rotate_left(31).wrapping_mul(P1);
        }
        s0.rotate_left(1)
            .wrapping_add(s1.rotate_left(7))
            .wrapping_add(s2.rotate_left(12))
            .wrapping_add(s3.rotate_left(18))
            ^ P3
    };
    for &b in tail {
        h1 ^= u64::from(b);
        h1 = h1.wrapping_mul(0x0100_0000_01b3);
    }
    let h2 = splitmix64(h1 ^ 0x9e37_79b9_7f4a_7c15) | 1;
    (h1, h2)
}

/// Lock-free concurrent Bloom filter using test-before-`fetch_or` on atomic
/// 64-bit words so repeated inserts avoid dirtying shared cache lines.
#[cfg(target_has_atomic = "64")]
#[derive(Debug)]
pub struct AtomicBloomFilter {
    bits: usize,
    hashes: usize,
    words: Vec<core::sync::atomic::AtomicU64>,
}

#[cfg(target_has_atomic = "64")]
impl AtomicBloomFilter {
    /// Creates an atomic Bloom filter sized to at least `bits` bits (minimum 64).
    #[must_use]
    pub fn new(bits: usize) -> Self {
        Self::with_hashes(bits, DEFAULT_HASHES)
    }

    /// Creates an atomic Bloom filter with an explicit probe count `hashes` (clamped to `>= 1`).
    #[must_use]
    pub fn with_hashes(bits: usize, hashes: usize) -> Self {
        let clamped_bits = bits.max(64);
        let words_len = clamped_bits.div_ceil(64);
        let mut words = Vec::with_capacity(words_len);
        for _ in 0..words_len {
            words.push(core::sync::atomic::AtomicU64::new(0));
        }
        Self {
            bits: words_len.saturating_mul(64),
            hashes: hashes.max(1),
            words,
        }
    }

    /// Lock-free insert using test-before-`fetch_or` to avoid unnecessary writes.
    pub fn insert(&self, item: &[u8]) {
        use core::sync::atomic::Ordering;
        let (h1, h2) = dual_hash(item);
        let m = u64::try_from(self.bits).unwrap_or(u64::MAX);
        for i in 0..self.hashes {
            let idx = probe_index(h1, h2, i, m);
            let word = idx / 64;
            let mask = 1_u64 << (idx % 64);
            if let Some(slot) = self.words.get(word)
                && (slot.load(Ordering::Relaxed) & mask) == 0
            {
                slot.fetch_or(mask, Ordering::Relaxed);
            }
        }
    }

    /// Returns `true` if `item` may be present, or `false` if definitely absent.
    #[must_use]
    pub fn contains(&self, item: &[u8]) -> bool {
        use core::sync::atomic::Ordering;
        let (h1, h2) = dual_hash(item);
        let m = u64::try_from(self.bits).unwrap_or(u64::MAX);
        for i in 0..self.hashes {
            let idx = probe_index(h1, h2, i, m);
            let word = idx / 64;
            let mask = 1_u64 << (idx % 64);
            if self
                .words
                .get(word)
                .is_none_or(|slot| (slot.load(Ordering::Relaxed) & mask) == 0)
            {
                return false;
            }
        }
        true
    }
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
