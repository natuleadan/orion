//! Deterministic [`BloomFilter`] adapter for negative-miss pre-filtering.
//!
//! The bitset algorithm lives in `orion-resilience`; this type exposes the
//! string-keyed surface.

/// Compact deterministic Bloom filter for O(k) negative-miss pre-filtering.
#[derive(Debug, Clone)]
pub struct BloomFilter {
    inner: orion_resilience::BloomFilter,
}

impl BloomFilter {
    /// Creates a [`BloomFilter`] sized to `num_words * 64` bits (minimum 4 words).
    #[must_use]
    pub fn new(num_words: usize) -> Self {
        let bits = num_words.max(4).saturating_mul(64);
        Self {
            // Three probes keep the false-positive curve of a string-keyed
            // filter at this size.
            inner: orion_resilience::BloomFilter::with_hashes(bits, 3),
        }
    }

    /// Inserts `key` into the filter.
    pub fn insert(&mut self, key: &str) {
        self.inner.insert(key.as_bytes());
    }

    /// Returns `false` if `key` was definitely never inserted.
    #[must_use]
    pub fn might_contain(&self, key: &str) -> bool {
        self.inner.contains(key.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::BloomFilter;

    #[test]
    fn string_keys_roundtrip_through_resilience_bits() {
        let mut bloom = BloomFilter::new(8);
        assert!(!bloom.might_contain("never-inserted"), "empty filter rejects every key");
        bloom.insert("present-key");
        assert!(bloom.might_contain("present-key"), "inserted key must hit");
    }
}
