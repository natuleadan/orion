//! Unsigned 256-bit arithmetic helpers for single-rounding decimal operations.

use crate::decimal::{Decimal, RoundingMode, decimal_overflow_err};
use crate::error::{DomainError, ErrorKind};

/// Sign classification without using a boolean parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Sign {
    Positive,
    Negative,
}

impl Sign {
    pub(crate) const fn from_i128(value: i128) -> Self {
        if value < 0 {
            Self::Negative
        } else {
            Self::Positive
        }
    }

    pub(crate) const fn product(self, other: Self) -> Self {
        match (self, other) {
            (Self::Positive, Self::Positive) | (Self::Negative, Self::Negative) => Self::Positive,
            (Self::Positive, Self::Negative) | (Self::Negative, Self::Positive) => Self::Negative,
        }
    }
}

/// Little-endian 256-bit unsigned integer `[lo0, lo1, hi0, hi1]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct U256(pub(crate) [u64; 4]);

impl U256 {
    pub(crate) const ZERO: Self = Self([0, 0, 0, 0]);
    pub(crate) const ONE: Self = Self([1, 0, 0, 0]);

    pub(crate) const fn from_u128(value: u128) -> Self {
        let [b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15] =
            value.to_le_bytes();
        let lo = u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]);
        let hi = u64::from_le_bytes([b8, b9, b10, b11, b12, b13, b14, b15]);
        Self([lo, hi, 0, 0])
    }

    pub(crate) const fn is_zero(self) -> bool {
        (self.0[0] | self.0[1] | self.0[2] | self.0[3]) == 0
    }

    pub(crate) const fn is_odd(self) -> bool {
        (self.0[0] & 1) == 1
    }

    pub(crate) fn to_u128(self) -> Option<u128> {
        if self.0[2] != 0 || self.0[3] != 0 {
            return None;
        }
        Some(u128::from(self.0[0]) | (u128::from(self.0[1]) << 64))
    }

    pub(crate) const fn cmp_val(self, rhs: Self) -> core::cmp::Ordering {
        let mut idx = 4;
        while idx > 0 {
            idx -= 1;
            if self.0[idx] < rhs.0[idx] {
                return core::cmp::Ordering::Less;
            }
            if self.0[idx] > rhs.0[idx] {
                return core::cmp::Ordering::Greater;
            }
        }
        core::cmp::Ordering::Equal
    }

    pub(crate) fn checked_add(self, rhs: Self) -> Option<Self> {
        let mut out = [0_u64; 4];
        let mut carry = 0_u128;
        let mut idx = 0;
        while idx < 4 {
            let sum = u128::from(self.0[idx]) + u128::from(rhs.0[idx]) + carry;
            out[idx] = low_u64(sum);
            carry = sum >> 64;
            idx += 1;
        }
        if carry != 0 {
            return None;
        }
        Some(Self(out))
    }

    pub(crate) fn checked_sub(self, rhs: Self) -> Option<Self> {
        let mut out = [0_u64; 4];
        let mut borrow = 0_u128;
        let mut idx = 0;
        while idx < 4 {
            let lhs_w = u128::from(self.0[idx]);
            let rhs_w = u128::from(rhs.0[idx]) + borrow;
            if lhs_w >= rhs_w {
                out[idx] = low_u64(lhs_w - rhs_w);
                borrow = 0;
            } else {
                out[idx] = low_u64((1_u128 << 64) + lhs_w - rhs_w);
                borrow = 1;
            }
            idx += 1;
        }
        if borrow != 0 {
            return None;
        }
        Some(Self(out))
    }

    pub(crate) const fn mul_u128(a: u128, b: u128) -> Self {
        let a0 = a & 0xFFFF_FFFF_FFFF_FFFF;
        let a1 = a >> 64;
        let b0 = b & 0xFFFF_FFFF_FFFF_FFFF;
        let b1 = b >> 64;

        let p00 = a0 * b0;
        let p01 = a0 * b1;
        let p10 = a1 * b0;
        let p11 = a1 * b1;

        let w0 = p00 & 0xFFFF_FFFF_FFFF_FFFF;
        let mid1 = (p00 >> 64) + (p01 & 0xFFFF_FFFF_FFFF_FFFF) + (p10 & 0xFFFF_FFFF_FFFF_FFFF);
        let w1 = mid1 & 0xFFFF_FFFF_FFFF_FFFF;
        let mid2 = (mid1 >> 64) + (p01 >> 64) + (p10 >> 64) + (p11 & 0xFFFF_FFFF_FFFF_FFFF);
        let w2 = mid2 & 0xFFFF_FFFF_FFFF_FFFF;
        let w3 = (mid2 >> 64) + (p11 >> 64);

        Self([low_u64(w0), low_u64(w1), low_u64(w2), low_u64(w3)])
    }

    pub(crate) fn checked_mul_u64(self, rhs: u64) -> Option<Self> {
        let mut out = [0_u64; 4];
        let mut carry = 0_u128;
        let mut idx = 0;
        while idx < 4 {
            let prod = u128::from(self.0[idx]) * u128::from(rhs) + carry;
            out[idx] = low_u64(prod);
            carry = prod >> 64;
            idx += 1;
        }
        if carry != 0 {
            return None;
        }
        Some(Self(out))
    }

    pub(crate) fn checked_mul_pow10(mut self, mut exp: u8) -> Option<Self> {
        while exp >= 19 {
            self = self.checked_mul_u64(10_000_000_000_000_000_000)?;
            exp -= 19;
        }
        while exp > 0 {
            self = self.checked_mul_u64(10)?;
            exp -= 1;
        }
        Some(self)
    }

    const fn shl1(self) -> Self {
        Self([
            self.0[0] << 1,
            (self.0[1] << 1) | (self.0[0] >> 63),
            (self.0[2] << 1) | (self.0[1] >> 63),
            (self.0[3] << 1) | (self.0[2] >> 63),
        ])
    }

    const fn bit(self, index: u32) -> bool {
        let word = word_index(index);
        let shift = index % 64;
        ((self.0[word] >> shift) & 1) == 1
    }

    const fn set_bit(mut self, index: u32) -> Self {
        let word = word_index(index);
        let shift = index % 64;
        self.0[word] |= 1_u64 << shift;
        self
    }

    /// Binary long division returning `(quotient, remainder)`.
    pub(crate) fn div_rem(self, divisor: Self) -> Option<(Self, Self)> {
        if divisor.is_zero() {
            return None;
        }
        let mut quotient = Self::ZERO;
        let mut rem = Self::ZERO;
        let mut bit_idx = 256_u32;
        while bit_idx > 0 {
            bit_idx -= 1;
            rem = rem.shl1();
            if self.bit(bit_idx) {
                rem.0[0] |= 1;
            }
            if !matches!(rem.cmp_val(divisor), core::cmp::Ordering::Less)
                && let Some(sub) = rem.checked_sub(divisor)
            {
                rem = sub;
                quotient = quotient.set_bit(bit_idx);
            }
        }
        Some((quotient, rem))
    }
}

pub(crate) const fn divide_by_zero_err() -> DomainError {
    DomainError::new(
        ErrorKind::InvalidInput,
        "DECIMAL_DIVIDE_BY_ZERO",
        "decimal division by zero",
    )
}

const fn low_u64(value: u128) -> u64 {
    let [b0, b1, b2, b3, b4, b5, b6, b7, ..] = value.to_le_bytes();
    u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7])
}

const fn word_index(bit_index: u32) -> usize {
    match bit_index / 64 {
        0 => 0,
        1 => 1,
        2 => 2,
        _ => 3,
    }
}

pub(crate) fn apply_rounding(
    quotient: U256,
    rem: U256,
    divisor: U256,
    sign: Sign,
    mode: RoundingMode,
) -> Result<U256, DomainError> {
    if rem.is_zero() {
        return Ok(quotient);
    }
    let increment = match mode {
        RoundingMode::TowardZero => false,
        RoundingMode::AwayFromZero => true,
        RoundingMode::Ceiling => matches!(sign, Sign::Positive),
        RoundingMode::Floor => matches!(sign, Sign::Negative),
        RoundingMode::HalfEven | RoundingMode::HalfAwayFromZero | RoundingMode::HalfTowardZero => {
            // Compare `2 * rem` against `divisor` without overflow.
            let cmp = match rem.checked_add(rem) {
                Some(twice) => twice.cmp_val(divisor),
                None => core::cmp::Ordering::Greater,
            };
            match cmp {
                core::cmp::Ordering::Less => false,
                core::cmp::Ordering::Greater => true,
                core::cmp::Ordering::Equal => match mode {
                    RoundingMode::HalfEven => quotient.is_odd(),
                    RoundingMode::HalfAwayFromZero => true,
                    _ => false,
                },
            }
        }
    };
    if increment {
        quotient.checked_add(U256::ONE).ok_or_else(decimal_overflow_err)
    } else {
        Ok(quotient)
    }
}

pub(crate) fn signed_from_u256(mag: U256, sign: Sign) -> Result<i128, DomainError> {
    let raw = mag.to_u128().ok_or_else(decimal_overflow_err)?;
    match sign {
        Sign::Positive => i128::try_from(raw).map_err(|_e| decimal_overflow_err()),
        Sign::Negative => {
            if raw == 0 {
                Ok(0)
            } else if raw == i128::MIN.unsigned_abs() {
                Ok(i128::MIN)
            } else {
                let pos = i128::try_from(raw).map_err(|_e| decimal_overflow_err())?;
                pos.checked_neg().ok_or_else(decimal_overflow_err)
            }
        }
    }
}

pub(crate) fn div_with_mode(
    lhs: Decimal,
    rhs: Decimal,
    target_scale: u8,
    mode: RoundingMode,
) -> Result<Decimal, DomainError> {
    if target_scale > Decimal::MAX_SCALE {
        return Err(decimal_overflow_err());
    }
    if rhs.mantissa() == 0 {
        return Err(divide_by_zero_err());
    }
    if lhs.mantissa() == 0 {
        return Decimal::new(0, target_scale);
    }
    let sign = Sign::from_i128(lhs.mantissa()).product(Sign::from_i128(rhs.mantissa()));
    let mut num = U256::from_u128(lhs.mantissa().unsigned_abs());
    let mut den = U256::from_u128(rhs.mantissa().unsigned_abs());

    // Result represents `(lhs_m * 10^(target_scale + rhs_s - lhs_s)) / rhs_m`.
    let shift = i16::from(target_scale) + i16::from(rhs.scale()) - i16::from(lhs.scale());
    if shift >= 0 {
        let exp = u8::try_from(shift).map_err(|_e| decimal_overflow_err())?;
        num = num.checked_mul_pow10(exp).ok_or_else(decimal_overflow_err)?;
    } else {
        let exp = u8::try_from(-shift).map_err(|_e| decimal_overflow_err())?;
        den = den.checked_mul_pow10(exp).ok_or_else(decimal_overflow_err)?;
    }

    let (quot, rem) = num.div_rem(den).ok_or_else(divide_by_zero_err)?;
    let rounded = apply_rounding(quot, rem, den, sign, mode)?;
    let mantissa = signed_from_u256(rounded, sign)?;
    Decimal::new(mantissa, target_scale)
}

pub(crate) fn mul_with_mode(
    lhs: Decimal,
    rhs: Decimal,
    target_scale: u8,
    mode: RoundingMode,
) -> Result<Decimal, DomainError> {
    if target_scale > Decimal::MAX_SCALE {
        return Err(decimal_overflow_err());
    }
    if lhs.mantissa() == 0 || rhs.mantissa() == 0 {
        return Decimal::new(0, target_scale);
    }
    let sign = Sign::from_i128(lhs.mantissa()).product(Sign::from_i128(rhs.mantissa()));
    let prod = U256::mul_u128(lhs.mantissa().unsigned_abs(), rhs.mantissa().unsigned_abs());
    let raw_scale = u16::from(lhs.scale()) + u16::from(rhs.scale());
    let target = u16::from(target_scale);

    let rounded = if raw_scale <= target {
        let exp = u8::try_from(target - raw_scale).map_err(|_e| decimal_overflow_err())?;
        prod.checked_mul_pow10(exp).ok_or_else(decimal_overflow_err)?
    } else {
        let exp = u8::try_from(raw_scale - target).map_err(|_e| decimal_overflow_err())?;
        let divisor = U256::ONE.checked_mul_pow10(exp).ok_or_else(decimal_overflow_err)?;
        let (quot, rem) = prod.div_rem(divisor).ok_or_else(decimal_overflow_err)?;
        apply_rounding(quot, rem, divisor, sign, mode)?
    };
    let mantissa = signed_from_u256(rounded, sign)?;
    Decimal::new(mantissa, target_scale)
}
