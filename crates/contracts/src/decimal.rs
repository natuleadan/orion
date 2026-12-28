//! Fixed-point decimal (`mantissa * 10^-scale`) with exact rounding, division,
//! allocation, parsing, and wire encoding (`no_std`).

use core::cmp::Ordering;
use core::fmt;
use core::hash::{Hash, Hasher};
use core::str::FromStr;

#[cfg(feature = "alloc")]
use alloc::vec::Vec;

use crate::decimal_alloc;
use crate::decimal_parse;
use crate::decimal_wide::{Sign, U256, apply_rounding, div_with_mode, mul_with_mode, signed_from_u256};
use crate::error::{DomainError, ErrorKind};

/// Rounding strategy applied when reducing decimal scale or dividing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum RoundingMode {
    /// Round ties to the nearest even digit (banker's rounding).
    #[default]
    HalfEven,
    /// Round ties away from zero.
    HalfAwayFromZero,
    /// Round ties toward zero.
    HalfTowardZero,
    /// Truncate toward zero.
    TowardZero,
    /// Round any non-zero remainder away from zero.
    AwayFromZero,
    /// Round toward positive infinity.
    Ceiling,
    /// Round toward negative infinity.
    Floor,
}

/// Fixed-point decimal (`mantissa * 10^-scale`) with checked arithmetic.
///
/// Equality, ordering, and hashing follow mathematical value (`1.00 == 1.0`,
/// `0 == 0.00`). Use [`Decimal::exact_eq`] to compare mantissa and scale literally.
#[derive(Debug, Clone, Copy, Default)]
pub struct Decimal {
    mantissa: i128,
    scale: u8,
}

impl Decimal {
    /// Maximum supported decimal scale.
    pub const MAX_SCALE: u8 = 38;
    /// Zero with scale `0`.
    pub const ZERO: Self = Self {
        mantissa: 0,
        scale: 0,
    };

    /// Constructs a validated [`Decimal`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `scale > MAX_SCALE`.
    pub const fn new(mantissa: i128, scale: u8) -> Result<Self, DomainError> {
        if scale > Self::MAX_SCALE {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "DECIMAL_SCALE_OVERFLOW",
                "decimal scale exceeds maximum",
            ));
        }
        Ok(Self { mantissa, scale })
    }

    /// Parses a plain or scientific-notation decimal string (`-123.45`, `1.5e-3`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] on malformed syntax, scale > 38, or `i128` overflow.
    pub fn parse_str(input: &str) -> Result<Self, DomainError> {
        decimal_parse::parse_decimal_str(input)
    }

    /// Encodes this decimal into a 17-byte little-endian wire payload.
    #[must_use]
    pub const fn to_le_bytes(self) -> [u8; 17] {
        decimal_parse::to_le_bytes(self)
    }

    /// Decodes a 17-byte little-endian wire payload into [`Decimal`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if the encoded scale exceeds [`Self::MAX_SCALE`].
    pub const fn from_le_bytes(bytes: [u8; 17]) -> Result<Self, DomainError> {
        decimal_parse::from_le_bytes(bytes)
    }

    /// Returns the signed 128-bit mantissa.
    #[must_use]
    pub const fn mantissa(self) -> i128 {
        self.mantissa
    }

    /// Returns the base-10 scale (`0..=38`).
    #[must_use]
    pub const fn scale(self) -> u8 {
        self.scale
    }

    /// Compares both mantissa and scale literally without normalization.
    #[must_use]
    pub const fn exact_eq(self, other: Self) -> bool {
        self.mantissa == other.mantissa && self.scale == other.scale
    }

    /// Strips trailing fractional zeros (`0.00` normalizes to `Decimal::ZERO`).
    #[must_use]
    pub const fn normalize(self) -> Self {
        if self.mantissa == 0 {
            return Self::ZERO;
        }
        let mut mantissa = self.mantissa;
        let mut scale = self.scale;
        while scale > 0 && mantissa % 10 == 0 {
            mantissa /= 10;
            scale -= 1;
        }
        Self { mantissa, scale }
    }

    /// Negates the decimal, guarding against `i128::MIN` overflow.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `mantissa == i128::MIN`.
    pub const fn checked_neg(self) -> Result<Self, DomainError> {
        match self.mantissa.checked_neg() {
            Some(m) => Ok(Self {
                mantissa: m,
                scale: self.scale,
            }),
            None => Err(decimal_overflow_err()),
        }
    }

    /// Rescales the decimal up to `target_scale` (`>= self.scale`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] on scale decrease, `MAX_SCALE` overflow, or `i128` overflow.
    pub fn checked_rescale(self, target_scale: u8) -> Result<Self, DomainError> {
        if target_scale > Self::MAX_SCALE || target_scale < self.scale {
            return Err(decimal_overflow_err());
        }
        let diff = target_scale - self.scale;
        let factor = pow10_i128(diff)?;
        let mantissa = self.mantissa.checked_mul(factor).ok_or_else(decimal_overflow_err)?;
        Ok(Self {
            mantissa,
            scale: target_scale,
        })
    }

    /// Rounds or rescales this decimal to `target_scale` using `mode`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `target_scale > MAX_SCALE` or `i128` overflows.
    pub fn round_dp(self, target_scale: u8, mode: RoundingMode) -> Result<Self, DomainError> {
        if target_scale > Self::MAX_SCALE {
            return Err(decimal_overflow_err());
        }
        if target_scale >= self.scale {
            return self.checked_rescale(target_scale);
        }
        let drop_digits = self.scale - target_scale;
        let divisor = U256::ONE
            .checked_mul_pow10(drop_digits)
            .ok_or_else(decimal_overflow_err)?;
        let sign = Sign::from_i128(self.mantissa);
        let mag = U256::from_u128(self.mantissa.unsigned_abs());
        let (quot, rem) = mag.div_rem(divisor).ok_or_else(decimal_overflow_err)?;
        let rounded = apply_rounding(quot, rem, divisor, sign, mode)?;
        let mantissa = signed_from_u256(rounded, sign)?;
        Self::new(mantissa, target_scale)
    }

    /// Rounds toward negative infinity to an integer decimal (`scale = 0`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] on overflow.
    pub fn floor(self) -> Result<Self, DomainError> {
        self.round_dp(0, RoundingMode::Floor)
    }

    /// Rounds toward positive infinity to an integer decimal (`scale = 0`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] on overflow.
    pub fn ceil(self) -> Result<Self, DomainError> {
        self.round_dp(0, RoundingMode::Ceiling)
    }

    /// Truncates fractional digits toward zero (`scale = 0`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] on overflow.
    pub fn trunc(self) -> Result<Self, DomainError> {
        self.round_dp(0, RoundingMode::TowardZero)
    }

    /// Adds two decimals with alignment and overflow protection.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] on scale or mantissa overflow.
    pub fn checked_add(self, rhs: Self) -> Result<Self, DomainError> {
        let (a, b, scale) = align_scales(self, rhs)?;
        let sum = a.checked_add(b).ok_or_else(decimal_overflow_err)?;
        Self::new(sum, scale)
    }

    /// Subtracts `rhs` from `self` with alignment and overflow protection.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] on scale or mantissa overflow.
    pub fn checked_sub(self, rhs: Self) -> Result<Self, DomainError> {
        let (a, b, scale) = align_scales(self, rhs)?;
        let diff = a.checked_sub(b).ok_or_else(decimal_overflow_err)?;
        Self::new(diff, scale)
    }

    /// Multiplies two decimals with scale and mantissa overflow protection.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if combined scale exceeds `MAX_SCALE` or mantissa overflows.
    pub fn checked_mul(self, rhs: Self) -> Result<Self, DomainError> {
        let scale = self
            .scale
            .checked_add(rhs.scale)
            .ok_or_else(decimal_overflow_err)?;
        if scale > Self::MAX_SCALE {
            return Err(decimal_overflow_err());
        }
        let mantissa = self
            .mantissa
            .checked_mul(rhs.mantissa)
            .ok_or_else(decimal_overflow_err)?;
        Self::new(mantissa, scale)
    }

    /// Multiplies two decimals using a 256-bit intermediate product and single rounding
    /// directly to `target_scale`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] on scale > `MAX_SCALE` or result overflow.
    pub fn mul_rounded(
        self,
        rhs: Self,
        target_scale: u8,
        mode: RoundingMode,
    ) -> Result<Self, DomainError> {
        mul_with_mode(self, rhs, target_scale, mode)
    }

    /// Divides `self` by `rhs` using 256-bit arithmetic, rounding to `target_scale`
    /// with [`RoundingMode::HalfEven`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] on division by zero, scale > `MAX_SCALE`, or overflow.
    pub fn checked_div(self, rhs: Self, target_scale: u8) -> Result<Self, DomainError> {
        div_with_mode(self, rhs, target_scale, RoundingMode::HalfEven)
    }

    /// Divides `self` by `rhs` using 256-bit arithmetic and explicit `mode`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] on division by zero, scale > `MAX_SCALE`, or overflow.
    pub fn div_rounded(
        self,
        rhs: Self,
        target_scale: u8,
        mode: RoundingMode,
    ) -> Result<Self, DomainError> {
        div_with_mode(self, rhs, target_scale, mode)
    }

    /// Computes the exact remainder `self % rhs` (`self - trunc(self / rhs) * rhs`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] on division by zero or overflow.
    pub fn checked_rem(self, rhs: Self) -> Result<Self, DomainError> {
        let whole_quot = div_with_mode(self, rhs, 0, RoundingMode::TowardZero)?;
        let prod = whole_quot.checked_mul(rhs)?;
        self.checked_sub(prod)
    }

    /// Allocates `self` across `weights` at `target_scale` into `out` so the exact sum
    /// of shares equals `self`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] on invalid weights, length mismatch, or overflow.
    pub fn allocate_into(
        self,
        weights: &[u64],
        target_scale: u8,
        out: &mut [Self],
    ) -> Result<(), DomainError> {
        decimal_alloc::allocate_into(self, weights, target_scale, out)
    }

    /// Allocates `self` across `weights` at `target_scale`, returning a `Vec<Decimal>`
    /// whose exact sum equals `self`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] on invalid weights or overflow.
    #[cfg(feature = "alloc")]
    pub fn allocate(self, weights: &[u64], target_scale: u8) -> Result<Vec<Self>, DomainError> {
        decimal_alloc::allocate(self, weights, target_scale)
    }
}

impl PartialEq for Decimal {
    fn eq(&self, other: &Self) -> bool {
        let a = self.normalize();
        let b = other.normalize();
        a.mantissa == b.mantissa && a.scale == b.scale
    }
}

impl Eq for Decimal {}

impl Hash for Decimal {
    fn hash<H: Hasher>(&self, state: &mut H) {
        let norm = self.normalize();
        norm.mantissa.hash(state);
        norm.scale.hash(state);
    }
}

impl PartialOrd for Decimal {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Decimal {
    fn cmp(&self, other: &Self) -> Ordering {
        let a = self.normalize();
        let b = other.normalize();
        match (a.mantissa.cmp(&0), b.mantissa.cmp(&0)) {
            (Ordering::Less, Ordering::Equal | Ordering::Greater)
            | (Ordering::Equal, Ordering::Greater) => return Ordering::Less,
            (Ordering::Greater, Ordering::Equal | Ordering::Less)
            | (Ordering::Equal, Ordering::Less) => return Ordering::Greater,
            (Ordering::Equal, Ordering::Equal) => return Ordering::Equal,
            _ => {}
        }
        let lhs_mag = U256::from_u128(a.mantissa.unsigned_abs());
        let rhs_mag = U256::from_u128(b.mantissa.unsigned_abs());
        let mag_ord = match a.scale.cmp(&b.scale) {
            Ordering::Equal => lhs_mag.cmp_val(rhs_mag),
            Ordering::Less => {
                let scaled = lhs_mag
                    .checked_mul_pow10(b.scale - a.scale)
                    .unwrap_or(U256([u64::MAX; 4]));
                scaled.cmp_val(rhs_mag)
            }
            Ordering::Greater => {
                let scaled = rhs_mag
                    .checked_mul_pow10(a.scale - b.scale)
                    .unwrap_or(U256([u64::MAX; 4]));
                lhs_mag.cmp_val(scaled)
            }
        };
        if a.mantissa < 0 {
            mag_ord.reverse()
        } else {
            mag_ord
        }
    }
}

impl FromStr for Decimal {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_str(s)
    }
}

impl fmt::Display for Decimal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.mantissa < 0 {
            f.write_str("-")?;
        }
        let abs = self.mantissa.unsigned_abs();
        if self.scale == 0 {
            return write!(f, "{abs}");
        }
        let mut div = 1_u128;
        for _ in 0..self.scale {
            div = div.saturating_mul(10);
        }
        let whole = abs / div;
        let frac = abs % div;
        let width = usize::from(self.scale);
        write!(f, "{whole}.{frac:0width$}")
    }
}

pub(crate) const fn decimal_overflow_err() -> DomainError {
    DomainError::new(
        ErrorKind::InvalidInput,
        "DECIMAL_OVERFLOW",
        "decimal arithmetic or scale overflow",
    )
}

fn pow10_i128(exp: u8) -> Result<i128, DomainError> {
    let mut res = 1_i128;
    for _ in 0..exp {
        res = res.checked_mul(10).ok_or_else(decimal_overflow_err)?;
    }
    Ok(res)
}

fn align_scales(a: Decimal, b: Decimal) -> Result<(i128, i128, u8), DomainError> {
    if a.scale == b.scale {
        return Ok((a.mantissa, b.mantissa, a.scale));
    }
    if a.scale < b.scale {
        let scaled = a.checked_rescale(b.scale)?;
        Ok((scaled.mantissa, b.mantissa, b.scale))
    } else {
        let scaled = b.checked_rescale(a.scale)?;
        Ok((a.mantissa, scaled.mantissa, a.scale))
    }
}

#[cfg(test)]
mod tests {
    use super::{Decimal, RoundingMode};

    #[test]
    fn rounding_modes_division_and_parse_behave_accurately() {
        let half_pos = Decimal::parse_str("2.5").expect("parse 2.5");
        let half_odd = Decimal::parse_str("3.5").expect("parse 3.5");
        let neg_half = Decimal::parse_str("-2.5").expect("parse -2.5");

        assert_eq!(half_pos.round_dp(0, RoundingMode::HalfEven).expect("even"), Decimal::new(2, 0).expect("2"));
        assert_eq!(half_odd.round_dp(0, RoundingMode::HalfEven).expect("even"), Decimal::new(4, 0).expect("4"));
        assert_eq!(half_pos.round_dp(0, RoundingMode::HalfAwayFromZero).expect("away"), Decimal::new(3, 0).expect("3"));
        assert_eq!(half_pos.round_dp(0, RoundingMode::HalfTowardZero).expect("toward"), Decimal::new(2, 0).expect("2"));
        assert_eq!(neg_half.round_dp(0, RoundingMode::Floor).expect("floor"), Decimal::new(-3, 0).expect("-3"));
        assert_eq!(neg_half.round_dp(0, RoundingMode::Ceiling).expect("ceil"), Decimal::new(-2, 0).expect("-2"));
        assert_eq!(neg_half.round_dp(0, RoundingMode::TowardZero).expect("trunc"), Decimal::new(-2, 0).expect("-2"));
        assert_eq!(neg_half.round_dp(0, RoundingMode::AwayFromZero).expect("away"), Decimal::new(-3, 0).expect("-3"));

        let one = Decimal::parse_str("1").expect("1");
        let three = Decimal::parse_str("3").expect("3");
        let third = one.checked_div(three, 4).expect("1/3");
        assert_eq!(third, Decimal::parse_str("0.3333").expect("0.3333"));
        assert!(one.checked_div(Decimal::ZERO, 2).is_err());

        let sci = Decimal::parse_str("1.25e-2").expect("sci");
        assert_eq!(sci, Decimal::parse_str("0.0125").expect("plain"));
        assert_eq!(Decimal::new(100, 2).expect("1.00"), Decimal::new(10, 1).expect("1.0"));
        assert!(!Decimal::new(100, 2).expect("1.00").exact_eq(Decimal::new(10, 1).expect("1.0")));

        let wire = sci.to_le_bytes();
        assert!(Decimal::from_le_bytes(wire).expect("wire").exact_eq(sci), "wire round-trip");
    }

    #[test]
    fn allocate_preserves_exact_sum_invariant() {
        let total = Decimal::parse_str("100.00").expect("100.00");
        let mut shares = [Decimal::ZERO; 3];
        total.allocate_into(&[1, 1, 1], 2, &mut shares).expect("allocate");
        assert_eq!(shares[0], Decimal::parse_str("33.34").expect("33.34"));
        assert_eq!(shares[1], Decimal::parse_str("33.33").expect("33.33"));
        assert_eq!(shares[2], Decimal::parse_str("33.33").expect("33.33"));
        let sum = shares[0]
            .checked_add(shares[1])
            .and_then(|s| s.checked_add(shares[2]))
            .expect("sum");
        assert_eq!(sum, total);
    }
}
