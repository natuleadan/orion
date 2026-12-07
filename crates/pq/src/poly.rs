//! Polynomial arithmetic over `R_q` for ML-KEM (FIPS 203).
//!
//! [`Poly`] holds standard-order coefficients while [`NttPoly`] holds
//! transform-domain coefficients. The types keep the domains apart so a
//! caller cannot mix them by accident; conversion runs through the NTT.
//!
//! # Examples
//!
//! ```
//! use orion_pq::poly::{NttPoly, Poly};
//!
//! let one = Poly::from_coefficients({
//!     let mut coeffs = [0_i16; 256];
//!     coeffs[0] = 1;
//!     coeffs
//! });
//! assert_eq!(Poly::multiply(&one, &one), one, "one is neutral");
//! ```

use crate::ntt::{
    Q, barrett_reduce, canonicalize, field_mul, gamma_at, inv_ntt, montgomery_reduce, ntt,
    to_montgomery,
};

/// Polynomial with 256 coefficients in `[0, q)`, standard order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Poly([i16; 256]);

/// Polynomial with 256 coefficients in `[0, q)`, NTT domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NttPoly([i16; 256]);

impl NttPoly {
    /// Wraps raw coefficients, reducing each into `[0, q)`.
    #[must_use]
    pub fn from_coefficients(coeffs: [i16; 256]) -> Self {
        let mut out = [0_i16; 256];
        let mut index = 0;
        while index < 256 {
            out[index] = canonicalize(barrett_reduce(coeffs[index]));
            index += 1;
        }
        Self(out)
    }
}

impl Poly {
    /// Zero polynomial.
    #[must_use]
    pub const fn zero() -> Self {
        Self([0_i16; 256])
    }

    /// Wraps raw coefficients, reducing each into `[0, q)`.
    #[must_use]
    pub fn from_coefficients(coeffs: [i16; 256]) -> Self {
        let mut out = [0_i16; 256];
        let mut index = 0;
        while index < 256 {
            out[index] = canonicalize(barrett_reduce(coeffs[index]));
            index += 1;
        }
        Self(out)
    }

    /// Borrows the coefficients in standard order.
    #[must_use]
    pub const fn as_array(&self) -> &[i16; 256] {
        &self.0
    }

    /// Coefficient-wise addition, result in `[0, q)`.
    #[must_use]
    pub fn add(&self, rhs: &Self) -> Self {
        let mut out = [0_i16; 256];
        for (index, slot) in out.iter_mut().enumerate() {
            let sum = self.0[index].wrapping_add(rhs.0[index]);
            let over = sum.wrapping_sub(Q);
            let mask = over.wrapping_shr(15);
            *slot = sum.wrapping_sub(Q & !mask);
        }
        Self(out)
    }

    /// Coefficient-wise subtraction, result in `[0, q)`.
    #[must_use]
    pub fn sub(&self, rhs: &Self) -> Self {
        let mut out = [0_i16; 256];
        for (index, slot) in out.iter_mut().enumerate() {
            *slot = canonicalize(self.0[index].wrapping_sub(rhs.0[index]));
        }
        Self(out)
    }

    /// Transforms into the NTT domain.
    #[must_use]
    pub fn ntt(&self) -> NttPoly {
        NttPoly(ntt(&self.0))
    }

    /// Multiplies two polynomials via the NTT (`mod x^256 + 1`).
    #[must_use]
    pub fn multiply(left: &Self, right: &Self) -> Self {
        left.ntt().basemul(&right.ntt()).inv_ntt()
    }
}

impl NttPoly {
    /// Borrows the transform-domain coefficients.
    #[must_use]
    pub const fn as_array(&self) -> &[i16; 256] {
        &self.0
    }

    /// Coefficient-wise addition, result in `[0, q)`.
    #[must_use]
    pub fn add(&self, rhs: &Self) -> Self {
        let mut out = [0_i16; 256];
        for (index, slot) in out.iter_mut().enumerate() {
            let sum = self.0[index].wrapping_add(rhs.0[index]);
            let over = sum.wrapping_sub(Q);
            let mask = over.wrapping_shr(15);
            *slot = sum.wrapping_sub(Q & !mask);
        }
        Self(out)
    }

    /// Pointwise product of transform-domain pairs (FIPS 203 basemul).
    ///
    /// Pair `i` multiplies modulo `x^2 - gamma_i` with the pair modulus
    /// from `gamma_at`; the right side is lifted into Montgomery form
    /// once so a single reduction finishes each accumulated sum.
    #[must_use]
    pub fn basemul(&self, rhs: &Self) -> Self {
        let mut out = [0_i16; 256];
        for pair in 0..128 {
            let first = 2 * pair;
            let second = first + 1;
            let factor = gamma_at(pair);
            let rhs_zero = to_montgomery(rhs.0[first]);
            let rhs_one = to_montgomery(rhs.0[second]);
            let rhs_one_scaled = field_mul(rhs_one, factor);
            let acc_zero = i32::from(self.0[first]) * i32::from(rhs_zero)
                + i32::from(self.0[second]) * i32::from(rhs_one_scaled);
            let acc_one = i32::from(self.0[first]) * i32::from(rhs_one)
                + i32::from(self.0[second]) * i32::from(rhs_zero);
            out[first] = canonicalize(montgomery_reduce(acc_zero));
            out[second] = canonicalize(montgomery_reduce(acc_one));
        }
        Self(out)
    }

    /// Transforms back into the standard domain.
    #[must_use]
    pub fn inv_ntt(&self) -> Poly {
        Poly(inv_ntt(&self.0))
    }
}

#[cfg(test)]
mod tests {
    use super::Poly;
    use crate::ntt::Q;

    fn deterministic(index: u64) -> Poly {
        let mut state = 0x243f_6a88_85a3_08d3_u64.wrapping_add(index);
        let mut coeffs = [0_i16; 256];
        for slot in &mut coeffs {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            *slot = i16::try_from((state >> 33) % u64::from(u16::try_from(Q).unwrap_or(0)))
                .unwrap_or(0);
        }
        Poly::from_coefficients(coeffs)
    }

    fn naive_multiply(left: &Poly, right: &Poly) -> Poly {
        let modulus = i64::from(Q);
        let mut acc = [0_i64; 256];
        for (i, a) in left.as_array().iter().enumerate() {
            for (j, b) in right.as_array().iter().enumerate() {
                let product = i64::from(*a) * i64::from(*b);
                let (position, sign) = if i + j < 256 {
                    (i + j, 1_i64)
                } else {
                    (i + j - 256, -1_i64)
                };
                acc[position] += sign * product;
            }
        }
        let mut out = [0_i16; 256];
        for (index, slot) in out.iter_mut().enumerate() {
            *slot = i16::try_from(acc[index].rem_euclid(modulus)).unwrap_or(0);
        }
        Poly::from_coefficients(out)
    }

    #[test]
    fn add_sub_cancel_and_saturate() {
        let max = Poly::from_coefficients([Q - 1; 256]);
        let doubled = max.add(&max);
        assert_eq!(doubled, Poly::from_coefficients([Q - 2; 256]), "wrap");
        assert_eq!(max.sub(&max), Poly::zero(), "cancel");
        assert_eq!(Poly::zero().sub(&max), Poly::from_coefficients([1; 256]), "neg");
    }

    #[test]
    fn one_is_neutral_and_zero_annihilates() {
        let mut coeffs = [0_i16; 256];
        coeffs[0] = 1;
        let one = Poly::from_coefficients(coeffs);
        let probe = deterministic(7);
        assert_eq!(Poly::multiply(&probe, &one), probe, "neutral");
        assert_eq!(Poly::multiply(&probe, &Poly::zero()), Poly::zero(), "zero");
    }

    #[test]
    fn multiply_matches_schoolbook_cyclic_product() {
        let first = deterministic(11);
        let second = deterministic(12);
        assert_eq!(Poly::multiply(&first, &second), naive_multiply(&first, &second), "school");
        assert_eq!(Poly::multiply(&second, &first), naive_multiply(&first, &second), "commute");
    }

    #[test]
    fn basemul_respects_ntt_linearity() {
        let first = deterministic(21);
        let second = deterministic(22);
        let via_ntt = first.ntt().basemul(&second.ntt()).inv_ntt();
        assert_eq!(via_ntt, naive_multiply(&first, &second), "basemul path");
        assert_eq!(first.add(&second).ntt(), first.ntt().add(&second.ntt()), "linear");
    }
}
