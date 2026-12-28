//! 4-bit saturating Count-Min frequency sketch for Window-TinyLFU admission (`no_std` + `alloc`).

use alloc::vec;
use alloc::vec::Vec;

const HALF_MASK: u64 = 0x7777_7777_7777_7777;
const ODD_MASK: u64 = 0x1111_1111_1111_1111;
const MAX_COUNTER: u8 = 15;

/// Cache-line-friendly 4-row × 4-bit frequency sketch with periodic halving.
#[derive(Debug, Clone)]
pub struct FrequencySketch {
    table: Vec<u64>,
    block_mask: usize,
    sample_size: u64,
    additions: u64,
}

impl FrequencySketch {
    /// Allocates power-of-two 4-bit counter blocks scaled to `target_entries`.
    #[must_use]
    pub fn with_capacity(target_entries: usize) -> Self {
        let entries = target_entries.max(64).next_power_of_two();
        // Each 64-bit word holds 16 four-bit counters; 4 words form one 4-row block.
        let blocks = (entries / 16).max(4).next_power_of_two();
        let sample_size = u64::try_from(entries.saturating_mul(10)).unwrap_or(u64::MAX);
        Self {
            table: vec![0_u64; blocks * 4],
            block_mask: blocks - 1,
            sample_size,
            additions: 0,
        }
    }

    /// Records one access for `hash`, halving all counters when `sample_size` is reached.
    pub fn increment(&mut self, hash: u64) {
        let block = self.block_index(hash);
        let mut h = spread(hash);
        let mut any_added = false;
        for row in 0..4_usize {
            let nibble = usize::try_from(h & 0x0f).unwrap_or(0);
            let word = &mut self.table[block * 4 + row];
            let shift = nibble * 4;
            let count = (*word >> shift) & 0x0f;
            if count < u64::from(MAX_COUNTER) {
                *word += 1_u64 << shift;
                any_added = true;
            }
            h = h.rotate_right(16);
        }
        if any_added {
            self.additions = self.additions.saturating_add(1);
            if self.additions >= self.sample_size {
                self.halve();
            }
        }
    }

    /// Estimates the frequency of `hash` in `0..=15` (minimum across the 4 rows).
    #[must_use]
    pub fn estimate(&self, hash: u64) -> u8 {
        let block = self.block_index(hash);
        let mut h = spread(hash);
        let mut min_val = MAX_COUNTER;
        for row in 0..4_usize {
            let nibble = usize::try_from(h & 0x0f).unwrap_or(0);
            let word = self.table[block * 4 + row];
            let count = u8::try_from((word >> (nibble * 4)) & 0x0f).unwrap_or(MAX_COUNTER);
            if count < min_val {
                min_val = count;
            }
            h = h.rotate_right(16);
        }
        min_val
    }

    /// Clears all counters and resets the addition count.
    pub fn clear(&mut self) {
        self.table.fill(0);
        self.additions = 0;
    }

    fn halve(&mut self) {
        let mut odd_count = 0_u64;
        for word in &mut self.table {
            odd_count = odd_count.saturating_add(u64::from((*word & ODD_MASK).count_ones()));
            *word = (*word >> 1) & HALF_MASK;
        }
        self.additions = (self.additions >> 1).saturating_sub(odd_count >> 2);
    }

    fn block_index(&self, hash: u64) -> usize {
        let mask_u64 = u64::try_from(self.block_mask).unwrap_or(0);
        usize::try_from(hash & mask_u64).unwrap_or(0)
    }
}

const fn spread(mut x: u64) -> u64 {
    x ^= x >> 17;
    x = x.wrapping_mul(0xed5a_d4bb);
    x ^= x >> 11;
    x = x.wrapping_mul(0xac4c_1b51);
    x ^ (x >> 15)
}

#[cfg(test)]
mod tests {
    use super::FrequencySketch;

    #[test]
    fn tracks_hot_vs_cold_frequency_and_saturates_at_fifteen() {
        let mut sketch = FrequencySketch::with_capacity(64);
        for _ in 0..25 {
            sketch.increment(0xAAAA_BBBB_CCCC_DDDD);
        }
        sketch.increment(0x1111_2222_3333_4444);
        assert_eq!(sketch.estimate(0xAAAA_BBBB_CCCC_DDDD), 15);
        assert!(sketch.estimate(0x1111_2222_3333_4444) <= 2);
    }
}
