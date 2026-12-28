//! `HyperLogLog` cardinality sketch with precision `p in 4..=16` and lossless merge (`no_std` + `alloc`).

use alloc::vec;
use alloc::vec::Vec;

use super::math::{ln_f64, pow2_neg_f64};
use super::{SketchError, mix_bytes};

/// Dense `HyperLogLog` cardinality estimator (`p` in `4..=16`, `2^p` 1-byte registers).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HyperLogLog {
    precision: u8,
    seed: u64,
    registers: Vec<u8>,
}

impl HyperLogLog {
    /// Creates an empty `HyperLogLog` sketch with `precision` in `4..=16`.
    ///
    /// # Errors
    ///
    /// Returns [`SketchError::InvalidParam`] if `precision < 4` or `precision > 16`.
    pub fn new(precision: u8, seed: u64) -> Result<Self, SketchError> {
        if !(4..=16).contains(&precision) {
            return Err(SketchError::InvalidParam);
        }
        let m = 1_usize << usize::from(precision);
        Ok(Self {
            precision,
            seed,
            registers: vec![0_u8; m],
        })
    }

    /// Returns the register precision `p`.
    #[must_use]
    pub const fn precision(&self) -> u8 {
        self.precision
    }

    /// Returns the number of registers (`2^p`).
    #[must_use]
    pub fn register_count(&self) -> usize {
        self.registers.len()
    }

    /// Adds `item` to the cardinality sketch.
    pub fn add(&mut self, item: &[u8]) {
        let hash = mix_bytes(self.seed, item);
        let p = u32::from(self.precision);
        let idx = usize::try_from(hash >> (64 - p)).unwrap_or(0);
        let remaining = hash << p;
        let max_zeros = 64 - p;
        let zeros = remaining.leading_zeros().min(max_zeros);
        let rank = u8::try_from(zeros + 1).unwrap_or(u8::MAX);
        if rank > self.registers[idx] {
            self.registers[idx] = rank;
        }
    }

    /// Merges `other` into `self` by taking the register-wise maximum.
    ///
    /// # Errors
    ///
    /// Returns [`SketchError::IncompatibleMerge`] if precision or seed differs.
    pub fn merge(&mut self, other: &Self) -> Result<(), SketchError> {
        if self.precision != other.precision || self.seed != other.seed {
            return Err(SketchError::IncompatibleMerge);
        }
        for (dst, &src) in self.registers.iter_mut().zip(other.registers.iter()) {
            if src > *dst {
                *dst = src;
            }
        }
        Ok(())
    }

    /// Estimates distinct cardinality using the harmonic mean with linear-counting small-range correction.
    #[must_use]
    pub fn estimate(&self) -> f64 {
        let m_usize = self.registers.len();
        let m = f64::from(u32::try_from(m_usize).unwrap_or(u32::MAX));
        let alpha = match self.precision {
            4 => 0.673,
            5 => 0.697,
            6 => 0.709,
            _ => 0.7213 / (1.0 + 1.079 / m),
        };
        let mut harmonic_sum = 0.0_f64;
        let mut zeros = 0_u32;
        for &reg in &self.registers {
            if reg == 0 {
                zeros = zeros.saturating_add(1);
            }
            harmonic_sum += pow2_neg_f64(reg);
        }
        let raw = alpha * m * m / harmonic_sum;
        if raw <= 2.5 * m && zeros > 0 {
            return m * ln_f64(m / f64::from(zeros));
        }
        raw
    }

    /// Resets all registers to zero.
    pub fn clear(&mut self) {
        self.registers.fill(0);
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use super::HyperLogLog;

    #[test]
    fn estimates_distinct_cardinality_and_merges_two_disjoint_sets() {
        let mut a = HyperLogLog::new(12, 11).expect("hll a");
        let mut b = HyperLogLog::new(12, 11).expect("hll b");
        for i in 0..2_000_u32 {
            a.add(format!("a-{i}").as_bytes());
        }
        for i in 0..2_000_u32 {
            b.add(format!("b-{i}").as_bytes());
        }
        let est_a = a.estimate();
        assert!((1_700.0..=2_300.0).contains(&est_a), "single set estimate off: {est_a}");

        a.merge(&b).expect("merge");
        let est_ab = a.estimate();
        assert!((3_500.0..=4_500.0).contains(&est_ab), "merged estimate off: {est_ab}");
    }
}
