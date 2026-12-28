//! KLL streaming mergeable quantile sketch (`no_std` + `alloc`).

use alloc::vec::Vec;

use super::{SketchError, splitmix64};

/// Streaming mergeable quantile sketch over `f64` samples (ignores NaN).
///
/// Preserves exact `min`, `max`, and total sample weight across compactions and merges.
#[derive(Debug, Clone)]
pub struct KllSketch {
    k: usize,
    compactors: Vec<Vec<f64>>,
    count: u64,
    min_val: f64,
    max_val: f64,
    rng: u64,
}

impl KllSketch {
    /// Initializes a KLL quantile sketch with compaction width `k >= 8`.
    ///
    /// # Errors
    ///
    /// Returns [`SketchError::InvalidParam`] if `k < 8`.
    pub fn new(k: usize, seed: u64) -> Result<Self, SketchError> {
        if k < 8 {
            return Err(SketchError::InvalidParam);
        }
        Ok(Self {
            k,
            compactors: alloc::vec![Vec::new()],
            count: 0,
            min_val: f64::INFINITY,
            max_val: f64::NEG_INFINITY,
            rng: seed ^ 0x9E37_79B9_7F4A_7C15,
        })
    }

    /// Returns the total number of finite samples observed.
    #[must_use]
    pub const fn count(&self) -> u64 {
        self.count
    }

    /// Returns `true` when no samples have been observed.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Returns the exact minimum observed sample (`None` if empty).
    #[must_use]
    pub const fn min(&self) -> Option<f64> {
        if self.count == 0 { None } else { Some(self.min_val) }
    }

    /// Returns the exact maximum observed sample (`None` if empty).
    #[must_use]
    pub const fn max(&self) -> Option<f64> {
        if self.count == 0 { None } else { Some(self.max_val) }
    }

    /// Adds a sample; `NaN` values are ignored.
    pub fn add(&mut self, value: f64) {
        if value.is_nan() {
            return;
        }
        if self.count == 0 || value < self.min_val {
            self.min_val = value;
        }
        if self.count == 0 || value > self.max_val {
            self.max_val = value;
        }
        self.count = self.count.saturating_add(1);
        self.compactors[0].push(value);
        self.compress_if_needed();
    }

    /// Merges `other` into `self`, preserving total weight and exact extrema.
    pub fn merge(&mut self, other: &Self) {
        if other.count == 0 {
            return;
        }
        if self.count == 0 || other.min_val < self.min_val {
            self.min_val = other.min_val;
        }
        if self.count == 0 || other.max_val > self.max_val {
            self.max_val = other.max_val;
        }
        self.count = self.count.saturating_add(other.count);
        while self.compactors.len() < other.compactors.len() {
            self.compactors.push(Vec::new());
        }
        for (level, src) in other.compactors.iter().enumerate() {
            self.compactors[level].extend_from_slice(src);
        }
        self.compress_if_needed();
    }

    /// Returns the total weight across all compactor levels (invariant: equals `count()`).
    #[must_use]
    pub fn total_weight(&self) -> u64 {
        let mut total = 0_u64;
        for (level, compactor) in self.compactors.iter().enumerate() {
            let weight = 1_u64.checked_shl(u32::try_from(level).unwrap_or(63)).unwrap_or(0);
            let len = u64::try_from(compactor.len()).unwrap_or(0);
            total = total.saturating_add(len.saturating_mul(weight));
        }
        total
    }

    /// Estimates the quantile at `phi in [0.0, 1.0]` (`None` when empty or invalid `phi`).
    #[must_use]
    pub fn quantile(&self, phi: f64) -> Option<f64> {
        if self.count == 0 || !phi.is_finite() || !(0.0..=1.0).contains(&phi) {
            return None;
        }
        if phi <= 0.0 {
            return Some(self.min_val);
        }
        if phi >= 1.0 {
            return Some(self.max_val);
        }
        let weighted = self.sorted_weighted_items();
        let target_weight = self.total_weight();
        let mut acc = 0_u64;
        for &(val, w) in &weighted {
            acc = acc.saturating_add(w);
            let frac = f64::from(u32::try_from(acc).unwrap_or(u32::MAX))
                / f64::from(u32::try_from(target_weight.max(1)).unwrap_or(u32::MAX));
            if frac >= phi {
                return Some(val);
            }
        }
        Some(self.max_val)
    }

    fn sorted_weighted_items(&self) -> Vec<(f64, u64)> {
        let mut items = Vec::new();
        for (level, compactor) in self.compactors.iter().enumerate() {
            let w = 1_u64.checked_shl(u32::try_from(level).unwrap_or(63)).unwrap_or(1);
            for &v in compactor {
                items.push((v, w));
            }
        }
        items.sort_by(|a, b| a.0.total_cmp(&b.0));
        items
    }

    fn level_capacity(&self, level: usize) -> usize {
        let top = self.compactors.len().saturating_sub(1);
        let depth = top.saturating_sub(level);
        // Geometric capacity decay `k * (2/3)^depth`, floored at 2.
        let mut cap = self.k;
        for _ in 0..depth {
            cap = (cap.saturating_mul(2)) / 3;
            if cap <= 2 {
                return 2;
            }
        }
        cap.max(2)
    }

    fn compress_if_needed(&mut self) {
        let mut level = 0;
        while level < self.compactors.len() {
            let cap = self.level_capacity(level);
            if self.compactors[level].len() >= cap {
                self.compact_level(level);
            }
            level += 1;
        }
    }

    fn compact_level(&mut self, level: usize) {
        if level + 1 >= self.compactors.len() {
            self.compactors.push(Vec::new());
        }
        self.compactors[level].sort_by(f64::total_cmp);
        self.rng = splitmix64(self.rng);
        let parity = usize::try_from(self.rng & 1).unwrap_or(0);
        let mut promoted = Vec::new();
        let mut leftover = Vec::new();
        let slice = &self.compactors[level];
        let mut idx = 0;
        // Keep last unpaired element if length is odd so total weight is conserved exactly.
        let pairs = (slice.len() / 2) * 2;
        while idx < pairs {
            promoted.push(slice[idx + parity]);
            idx += 2;
        }
        if pairs < slice.len() {
            leftover.push(slice[pairs]);
        }
        self.compactors[level] = leftover;
        self.compactors[level + 1].extend(promoted);
    }
}

#[cfg(test)]
mod tests {
    use super::KllSketch;

    #[test]
    fn preserves_exact_weight_and_accurate_median_across_merge() {
        let mut a = KllSketch::new(64, 1).expect("kll a");
        let mut b = KllSketch::new(64, 2).expect("kll b");
        a.add(f64::NAN);
        assert!(a.is_empty());

        for i in 1..=500_u32 {
            a.add(f64::from(i));
        }
        for i in 501..=1_000_u32 {
            b.add(f64::from(i));
        }
        assert_eq!(a.total_weight(), 500);
        assert_eq!(b.total_weight(), 500);

        a.merge(&b);
        assert_eq!(a.count(), 1_000);
        assert_eq!(a.total_weight(), 1_000, "weight conserved after merge");
        assert_eq!(a.min(), Some(1.0));
        assert_eq!(a.max(), Some(1_000.0));
        let p50 = a.quantile(0.5).expect("p50");
        assert!((460.0..=540.0).contains(&p50), "median out of bounds: {p50}");
    }
}
