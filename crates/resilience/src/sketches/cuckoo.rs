//! Fixed-capacity four-way Cuckoo membership filter with atomic eviction rollback (`no_std` + `alloc`).

use alloc::vec;
use alloc::vec::Vec;

use super::{SketchError, mix_bytes, splitmix64};

const BUCKET_SLOTS: usize = 4;
const MAX_KICKS: usize = 500;

/// Space-efficient membership filter supporting `insert`, `contains`, and `remove`.
///
/// Uses 4-slot buckets of 16-bit non-zero fingerprints (`0` = empty) and rolls back
/// the entire eviction chain when an insert cannot find a free slot (`SketchError::FilterFull`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CuckooFilter {
    buckets: Vec<[u16; BUCKET_SLOTS]>,
    bucket_mask: usize,
    seed: u64,
    len: usize,
    kick_nonce: u64,
}

impl CuckooFilter {
    /// Allocates a Cuckoo membership filter holding at least `expected_items` (`>= 4`).
    #[must_use]
    pub fn with_capacity(expected_items: usize, seed: u64) -> Self {
        let needed_buckets = expected_items.div_ceil(BUCKET_SLOTS).max(2).next_power_of_two();
        Self {
            buckets: vec![[0_u16; BUCKET_SLOTS]; needed_buckets],
            bucket_mask: needed_buckets - 1,
            seed,
            len: 0,
            kick_nonce: seed ^ 0xA5A5_5A5A_1234_5678,
        }
    }

    /// Returns the number of stored fingerprints.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns total slot capacity (`buckets * 4`).
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.buckets.len().saturating_mul(BUCKET_SLOTS)
    }

    /// Inserts `item`, returning [`SketchError::FilterFull`] without mutating state if full.
    ///
    /// # Errors
    ///
    /// Returns [`SketchError::FilterFull`] if no placement is found within `MAX_KICKS` relocations.
    pub fn insert(&mut self, item: &[u8]) -> Result<(), SketchError> {
        let (fp, i1) = self.fingerprint_and_index(item);
        let i2 = self.alt_index(i1, fp);
        if self.insert_into_bucket(i1, fp) || self.insert_into_bucket(i2, fp) {
            self.len = self.len.saturating_add(1);
            return Ok(());
        }

        // Record relocation trail so we can roll back transactionally on FilterFull.
        let mut trail: Vec<(usize, usize, u16)> = Vec::with_capacity(16);
        let mut cur_idx = if (self.next_kick() & 1) == 0 { i1 } else { i2 };
        let mut cur_fp = fp;

        for _ in 0..MAX_KICKS {
            let slot = usize::try_from(self.next_kick() & 3).unwrap_or(0);
            let evicted = self.buckets[cur_idx][slot];
            trail.push((cur_idx, slot, evicted));
            self.buckets[cur_idx][slot] = cur_fp;
            cur_fp = evicted;
            cur_idx = self.alt_index(cur_idx, cur_fp);
            if self.insert_into_bucket(cur_idx, cur_fp) {
                self.len = self.len.saturating_add(1);
                return Ok(());
            }
        }

        // Roll back every swapped slot in reverse order.
        for &(b_idx, slot, orig_fp) in trail.iter().rev() {
            self.buckets[b_idx][slot] = orig_fp;
        }
        Err(SketchError::FilterFull)
    }

    /// Returns `true` if `item` may be in the filter (`false` guarantees absence).
    #[must_use]
    pub fn contains(&self, item: &[u8]) -> bool {
        let (fp, i1) = self.fingerprint_and_index(item);
        let i2 = self.alt_index(i1, fp);
        self.buckets[i1].contains(&fp) || self.buckets[i2].contains(&fp)
    }

    /// Removes one occurrence of `item`, returning `true` if found and removed.
    pub fn remove(&mut self, item: &[u8]) -> bool {
        let (fp, i1) = self.fingerprint_and_index(item);
        let i2 = self.alt_index(i1, fp);
        if self.remove_from_bucket(i1, fp) || self.remove_from_bucket(i2, fp) {
            self.len = self.len.saturating_sub(1);
            return true;
        }
        false
    }

    /// Clears all buckets.
    pub fn clear(&mut self) {
        self.buckets.fill([0_u16; BUCKET_SLOTS]);
        self.len = 0;
    }

    fn insert_into_bucket(&mut self, idx: usize, fp: u16) -> bool {
        for slot in &mut self.buckets[idx] {
            if *slot == 0 {
                *slot = fp;
                return true;
            }
        }
        false
    }

    fn remove_from_bucket(&mut self, idx: usize, fp: u16) -> bool {
        for slot in &mut self.buckets[idx] {
            if *slot == fp {
                *slot = 0;
                return true;
            }
        }
        false
    }

    fn fingerprint_and_index(&self, item: &[u8]) -> (u16, usize) {
        let h = mix_bytes(self.seed, item);
        let [b0, b1, ..] = h.to_le_bytes();
        let raw = u16::from_le_bytes([b0, b1]);
        let fp = if raw == 0 { 1 } else { raw };
        let mask_u64 = u64::try_from(self.bucket_mask).unwrap_or(0);
        let idx = usize::try_from((h >> 16) & mask_u64).unwrap_or(0);
        (fp, idx)
    }

    fn alt_index(&self, idx: usize, fp: u16) -> usize {
        let fh = splitmix64(u64::from(fp) ^ self.seed);
        let mask_u64 = u64::try_from(self.bucket_mask).unwrap_or(0);
        let idx_u64 = u64::try_from(idx).unwrap_or(0);
        usize::try_from((idx_u64 ^ fh) & mask_u64).unwrap_or(0)
    }

    fn next_kick(&mut self) -> u64 {
        self.kick_nonce = splitmix64(self.kick_nonce);
        self.kick_nonce
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use super::CuckooFilter;

    #[test]
    fn insert_contains_and_remove_have_zero_false_negatives() {
        let mut filter = CuckooFilter::with_capacity(256, 7);
        for i in 0..120_u32 {
            let key = format!("item-{i}");
            filter.insert(key.as_bytes()).expect("insert");
        }
        assert_eq!(filter.len(), 120);
        for i in 0..120_u32 {
            let key = format!("item-{i}");
            assert!(filter.contains(key.as_bytes()), "missing inserted key {i}");
        }
        // Remove even keys and confirm all odd keys remain present.
        for i in (0..120_u32).step_by(2) {
            let key = format!("item-{i}");
            assert!(filter.remove(key.as_bytes()), "remove even key {i}");
        }
        assert_eq!(filter.len(), 60);
        for i in (1..120_u32).step_by(2) {
            let key = format!("item-{i}");
            assert!(filter.contains(key.as_bytes()), "odd key {i} lost after remove");
        }
    }
}
