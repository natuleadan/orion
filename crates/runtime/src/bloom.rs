//! Deterministic O(k) [`BloomFilter`] for negative-miss pre-filtering.

/// Compact deterministic Bloom filter for O(k) negative-miss pre-filtering.
#[derive(Debug, Clone)]
pub struct BloomFilter {
    bits: Vec<u64>,
    bit_len: usize,
}

impl BloomFilter {
    /// Creates a [`BloomFilter`] sized to `num_words * 64` bits.
    pub fn new(num_words: usize) -> Self {
        let words = num_words.max(4);
        Self {
            bits: vec![0_u64; words],
            bit_len: words * 64,
        }
    }

    /// Inserts `key` into the filter.
    pub fn insert(&mut self, key: &str) {
        for idx in self.hashes(key) {
            let word = idx / 64;
            let bit = idx % 64;
            if let Some(slot) = self.bits.get_mut(word) {
                *slot |= 1_u64 << bit;
            }
        }
    }

    /// Returns `false` if `key` was definitely never inserted.
    pub fn might_contain(&self, key: &str) -> bool {
        self.hashes(key).into_iter().all(|idx| {
            let word = idx / 64;
            let bit = idx % 64;
            self.bits
                .get(word)
                .is_some_and(|slot| (*slot & (1_u64 << bit)) != 0)
        })
    }

    fn hashes(&self, key: &str) -> [usize; 3] {
        let mut h1 = 0xcbf2_9ce4_8422_2325_u64;
        let mut h2 = 0x9e37_79b9_7f4a_7c15_u64;
        for &b in key.as_bytes() {
            h1 ^= u64::from(b);
            h1 = h1.wrapping_mul(0x0100_0000_01b3);
            h2 = h2.wrapping_add(u64::from(b)).rotate_left(13);
        }
        let m = u64::try_from(self.bit_len).unwrap_or(256);
        let i1 = usize::try_from(h1 % m).unwrap_or(0);
        let i2 = usize::try_from(h2 % m).unwrap_or(0);
        let i3 = usize::try_from((h1 ^ h2) % m).unwrap_or(0);
        [i1, i2, i3]
    }
}
