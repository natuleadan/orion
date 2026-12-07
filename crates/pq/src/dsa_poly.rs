//! Polynomial arithmetic over the ML-DSA ring (FIPS 204).
//!
//! [`DsaPoly`] holds standard-order coefficients and [`NttDsaPoly`]
//! holds transform-domain coefficients, both in `[0, q)`. Pointwise
//! multiplication in the NTT domain corresponds to cyclic convolution
//! modulo `x^256 + 1`, verified against a schoolbook oracle below.
//!
//! # Examples
//!
//! ```
//! use orion_pq::dsa_poly::DsaPoly;
//!
//! let one = DsaPoly::from_coefficients({
//!     let mut coeffs = [0_i32; 256];
//!     coeffs[0] = 1;
//!     coeffs
//! });
//! assert_eq!(DsaPoly::multiply(&one, &one), one, "one is neutral");
//! ```

use crate::dsa_ntt::{Q, canonicalize, field_mul, inv_ntt, ntt, to_montgomery};

/// Polynomial with 256 coefficients in `[0, q)`, standard order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DsaPoly([i32; 256]);

/// Polynomial with 256 coefficients in `[0, q)`, NTT domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NttDsaPoly([i32; 256]);

impl DsaPoly {
    /// Zero polynomial.
    #[must_use]
    pub const fn zero() -> Self {
        Self([0_i32; 256])
    }

    /// Wraps coefficients reduced into `[0, q)`.
    #[must_use]
    pub fn from_coefficients(coeffs: [i32; 256]) -> Self {
        let mut out = [0_i32; 256];
        let mut index = 0;
        while index < 256 {
            out[index] = finish(coeffs[index]);
            index += 1;
        }
        Self(out)
    }

    /// Borrows the coefficients in standard order.
    #[must_use]
    pub const fn as_array(&self) -> &[i32; 256] {
        &self.0
    }

    /// Coefficient-wise addition, result in `[0, q)`.
    #[must_use]
    pub fn add(&self, rhs: &Self) -> Self {
        let mut out = [0_i32; 256];
        for (index, slot) in out.iter_mut().enumerate() {
            let sum = self.0[index].wrapping_add(rhs.0[index]);
            let over = sum.wrapping_sub(Q);
            *slot = over.wrapping_add(over.wrapping_shr(31) & Q);
        }
        Self(out)
    }

    /// Coefficient-wise subtraction, result in `[0, q)`.
    #[must_use]
    pub fn sub(&self, rhs: &Self) -> Self {
        let mut out = [0_i32; 256];
        for (index, slot) in out.iter_mut().enumerate() {
            *slot = canonicalize(self.0[index].wrapping_sub(rhs.0[index]));
        }
        Self(out)
    }

    /// Transforms into the NTT domain.
    #[must_use]
    pub fn ntt(&self) -> NttDsaPoly {
        NttDsaPoly(ntt(&self.0))
    }

    /// Multiplies two polynomials via the NTT (`mod x^256 + 1`).
    #[must_use]
    pub fn multiply(left: &Self, right: &Self) -> Self {
        left.ntt().pointwise(&right.ntt()).inv_ntt()
    }
}

/// Reduces `value` with `|value| < 9 * q` into `[0, q)` in fixed work.
fn finish(mut value: i32) -> i32 {
    let mut round = 0;
    while round < 18 {
        let below = value.wrapping_sub(Q);
        value = below.wrapping_add(below.wrapping_shr(31) & Q);
        let above = value;
        value = above.wrapping_add(above.wrapping_shr(31) & Q);
        round += 1;
    }
    value
}

impl NttDsaPoly {
    /// Wraps transform-domain coefficients in `[0, q)`.
    #[must_use]
    pub fn from_coefficients(coeffs: [i32; 256]) -> Self {
        let mut out = [0_i32; 256];
        let mut index = 0;
        while index < 256 {
            out[index] = finish(coeffs[index]);
            index += 1;
        }
        Self(out)
    }

    /// Zero polynomial in the transform domain.
    #[must_use]
    pub const fn zero() -> Self {
        Self([0_i32; 256])
    }

    /// Borrows the transform-domain coefficients.
    #[must_use]
    pub const fn as_array(&self) -> &[i32; 256] {
        &self.0
    }

    /// Coefficient-wise addition, result in `[0, q)`.
    #[must_use]
    pub fn add(&self, rhs: &Self) -> Self {
        let mut out = [0_i32; 256];
        for (index, slot) in out.iter_mut().enumerate() {
            let sum = self.0[index].wrapping_add(rhs.0[index]);
            let over = sum.wrapping_sub(Q);
            *slot = over.wrapping_add(over.wrapping_shr(31) & Q);
        }
        Self(out)
    }

    /// Coefficient-wise subtraction, result in `[0, q)`.
    #[must_use]
    pub fn sub(&self, rhs: &Self) -> Self {
        let mut out = [0_i32; 256];
        for (index, slot) in out.iter_mut().enumerate() {
            *slot = canonicalize(self.0[index].wrapping_sub(rhs.0[index]));
        }
        Self(out)
    }

    /// Pointwise product of transform-domain coefficients.
    ///
    /// The right side is lifted into Montgomery form once so a single
    /// reduction finishes each product.
    #[must_use]
    pub fn pointwise(&self, rhs: &Self) -> Self {
        let mut scaled = [0_i32; 256];
        for (index, slot) in scaled.iter_mut().enumerate() {
            *slot = to_montgomery(rhs.0[index]);
        }
        let mut out = [0_i32; 256];
        for (index, slot) in out.iter_mut().enumerate() {
            *slot = field_mul(self.0[index], scaled[index]);
        }
        Self(out)
    }

    /// Transforms back into the standard domain.
    #[must_use]
    pub fn inv_ntt(&self) -> DsaPoly {
        DsaPoly(inv_ntt(&self.0))
    }
}

#[cfg(test)]
mod tests {
    use super::DsaPoly;

    fn deterministic(seed: u64) -> DsaPoly {
        let mut state = seed;
        let mut coeffs = [0_i32; 256];
        for slot in &mut coeffs {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            *slot = i32::try_from((state >> 33) % 8_380_417).unwrap_or(0);
        }
        DsaPoly::from_coefficients(coeffs)
    }

    fn naive_cyclic(left: &DsaPoly, right: &DsaPoly) -> DsaPoly {
        let modulus = i64::from(super::Q);
        let mut acc = [0_i64; 256];
        for (i, a) in left.as_array().iter().enumerate() {
            for (j, b) in right.as_array().iter().enumerate() {
                let product = i64::from(*a) * i64::from(*b);
                let (position, sign) = if i + j < 256 { (i + j, 1_i64) } else { (i + j - 256, -1_i64) };
                acc[position] += sign * product;
            }
        }
        let mut out = [0_i32; 256];
        for (index, slot) in out.iter_mut().enumerate() {
            *slot = i32::try_from(acc[index].rem_euclid(modulus)).unwrap_or(0);
        }
        DsaPoly::from_coefficients(out)
    }

    #[test]
    fn add_sub_cancel_and_saturate() {
        let max = DsaPoly::from_coefficients([super::Q - 1; 256]);
        let doubled = max.add(&max);
        assert_eq!(doubled, DsaPoly::from_coefficients([super::Q - 2; 256]), "wrap");
        assert_eq!(max.sub(&max), DsaPoly::zero(), "cancel");
        assert_eq!(DsaPoly::zero().sub(&max), DsaPoly::from_coefficients([1; 256]), "neg");
    }

    #[test]
    fn one_is_neutral_and_zero_annihilates() {
        let mut coeffs = [0_i32; 256];
        coeffs[0] = 1;
        let one = DsaPoly::from_coefficients(coeffs);
        let probe = deterministic(7);
        assert_eq!(DsaPoly::multiply(&probe, &one), probe, "neutral");
        assert_eq!(DsaPoly::multiply(&probe, &DsaPoly::zero()), DsaPoly::zero(), "zero");
    }

    #[test]
    fn multiply_matches_schoolbook_cyclic_product() {
        let first = deterministic(11);
        let second = deterministic(12);
        assert_eq!(DsaPoly::multiply(&first, &second), naive_cyclic(&first, &second), "school");
        assert_eq!(DsaPoly::multiply(&second, &first), naive_cyclic(&first, &second), "commute");
    }

    #[test]
    fn pointwise_matches_multiply_on_single_terms() {
        let mut first = [0_i32; 256];
        first[0] = 1234;
        let mut second = [0_i32; 256];
        second[0] = 5678;
        let product = DsaPoly::from_coefficients(first)
            .ntt()
            .pointwise(&DsaPoly::from_coefficients(second).ntt())
            .inv_ntt();
        assert_eq!(product, naive_cyclic(&DsaPoly::from_coefficients(first), &DsaPoly::from_coefficients(second)), "terms");
    }
}
