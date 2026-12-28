//! Count-Min frequency sketch with conservative update and merge (`no_std` + `alloc`).

use alloc::vec;
use alloc::vec::Vec;

use super::math::{ceil_to_usize, ln_f64};
use super::{SketchError, mix_bytes, splitmix64};

/// Bounded Count-Min sketch estimating point frequencies (`estimate >= true_count`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CountMinSketch {
    width: usize,
    depth: usize,
    seed: u64,
    cells: Vec<u64>,
}

impl CountMinSketch {
    /// Creates a sketch with explicit `width >= 1` and `depth >= 1`.
    ///
    /// # Errors
    ///
    /// Returns [`SketchError::InvalidParam`] when `width == 0`, `depth == 0`, or `width * depth` overflows.
    pub fn new_grid(width: usize, depth: usize, seed: u64) -> Result<Self, SketchError> {
        if width == 0 || depth == 0 {
            return Err(SketchError::InvalidParam);
        }
        let total = width.checked_mul(depth).ok_or(SketchError::InvalidParam)?;
        Ok(Self {
            width,
            depth,
            seed,
            cells: vec![0_u64; total],
        })
    }

    /// Creates a sketch sized for relative error `epsilon in (0, 1)` and failure probability `delta in (0, 1)`.
    ///
    /// # Errors
    ///
    /// Returns [`SketchError::InvalidParam`] if `epsilon` or `delta` is out of `(0, 1)`.
    pub fn from_bounds(epsilon: f64, delta: f64, seed: u64) -> Result<Self, SketchError> {
        if !epsilon.is_finite() || !delta.is_finite() || epsilon <= 0.0 || epsilon >= 1.0 || delta <= 0.0 || delta >= 1.0 {
            return Err(SketchError::InvalidParam);
        }
        let width = ceil_to_usize(core::f64::consts::E / epsilon).max(1);
        let depth = ceil_to_usize(-ln_f64(delta)).max(1);
        Self::new_grid(width, depth, seed)
    }

    /// Returns table width.
    #[must_use]
    pub const fn columns(&self) -> usize {
        self.width
    }

    /// Returns row depth.
    #[must_use]
    pub const fn rows(&self) -> usize {
        self.depth
    }

    /// Standard linear update (preserves exact mergeability across shards).
    pub fn add(&mut self, item: &[u8], count: u64) {
        let (h1, h2) = self.hashes(item);
        for row in 0..self.depth {
            let idx = self.cell_index(row, h1, h2);
            self.cells[idx] = self.cells[idx].saturating_add(count);
        }
    }

    /// Conservative update: only increments rows up to `min_estimate + count`,
    /// reducing overestimation under heavy skew.
    pub fn increment_conservative(&mut self, item: &[u8], count: u64) {
        let (h1, h2) = self.hashes(item);
        let mut min_val = u64::MAX;
        for row in 0..self.depth {
            let idx = self.cell_index(row, h1, h2);
            if self.cells[idx] < min_val {
                min_val = self.cells[idx];
            }
        }
        let target = min_val.saturating_add(count);
        for row in 0..self.depth {
            let idx = self.cell_index(row, h1, h2);
            if self.cells[idx] < target {
                self.cells[idx] = target;
            }
        }
    }

    /// Returns the point frequency estimate (`>= true_count`).
    #[must_use]
    pub fn estimate(&self, item: &[u8]) -> u64 {
        let (h1, h2) = self.hashes(item);
        let mut min_val = u64::MAX;
        for row in 0..self.depth {
            let idx = self.cell_index(row, h1, h2);
            if self.cells[idx] < min_val {
                min_val = self.cells[idx];
            }
        }
        min_val
    }

    /// Merges `other` into `self` by saturating element-wise addition.
    ///
    /// # Errors
    ///
    /// Returns [`SketchError::IncompatibleMerge`] if width, depth, or seed differs.
    pub fn merge(&mut self, other: &Self) -> Result<(), SketchError> {
        if self.width != other.width || self.depth != other.depth || self.seed != other.seed {
            return Err(SketchError::IncompatibleMerge);
        }
        for (dst, &src) in self.cells.iter_mut().zip(other.cells.iter()) {
            *dst = dst.saturating_add(src);
        }
        Ok(())
    }

    /// Resets all counters to zero.
    pub fn clear(&mut self) {
        self.cells.fill(0);
    }

    fn hashes(&self, item: &[u8]) -> (u64, u64) {
        let h1 = mix_bytes(self.seed, item);
        let h2 = splitmix64(h1 ^ 0xD6E8_FEB8_6659_FD93);
        (h1, h2)
    }

    fn cell_index(&self, row: usize, h1: u64, h2: u64) -> usize {
        let r = u64::try_from(row).unwrap_or(0);
        let w = u64::try_from(self.width).unwrap_or(1);
        let col = usize::try_from(h1.wrapping_add(r.wrapping_mul(h2)) % w).unwrap_or(0);
        row * self.width + col
    }
}

#[cfg(test)]
mod tests {
    use super::CountMinSketch;

    #[test]
    fn estimate_never_underestimates_and_merges_cleanly() {
        let mut a = CountMinSketch::from_bounds(0.01, 0.01, 9).expect("cms a");
        let mut b = CountMinSketch::new_grid(a.columns(), a.rows(), 9).expect("cms b");
        a.add(b"hot", 50);
        a.increment_conservative(b"warm", 12);
        b.add(b"hot", 30);
        assert!(a.estimate(b"hot") >= 50);
        assert!(a.estimate(b"warm") >= 12);
        a.merge(&b).expect("merge");
        assert!(a.estimate(b"hot") >= 80);
    }
}
