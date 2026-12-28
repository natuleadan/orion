//! Strict string parsing (plain and scientific notation) and 17-byte LE wire codec for `Decimal`.

use crate::decimal::{Decimal, decimal_overflow_err};
use crate::decimal_wide::{Sign, U256, signed_from_u256};
use crate::error::{DomainError, ErrorKind};

const MAX_DECIMAL_STR_LEN: usize = 128;

const fn invalid_decimal_str() -> DomainError {
    DomainError::new(
        ErrorKind::InvalidInput,
        "DECIMAL_PARSE_INVALID",
        "invalid decimal string syntax",
    )
}

/// Parses a plain or scientific-notation decimal string (`-123.45`, `1.5e-3`, `+42E2`).
///
/// Rejects whitespace, underscores, NaN/Inf, empty strings, and inputs exceeding 128 bytes.
///
/// # Errors
///
/// Returns [`ErrorKind::InvalidInput`] on malformed syntax, scale > 38, or `i128` overflow.
pub(crate) fn parse_decimal_str(input: &str) -> Result<Decimal, DomainError> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_DECIMAL_STR_LEN {
        return Err(invalid_decimal_str());
    }
    let mut idx = 0;
    let sign = match bytes[idx] {
        b'-' => {
            idx += 1;
            Sign::Negative
        }
        b'+' => {
            idx += 1;
            Sign::Positive
        }
        _ => Sign::Positive,
    };

    let mut mag = 0_u128;
    let mut digits = 0_usize;
    let mut frac_digits = 0_i32;
    let mut seen_dot = false;

    while idx < bytes.len() {
        let byte = bytes[idx];
        match byte {
            b'0'..=b'9' => {
                let digit = u128::from(byte - b'0');
                mag = mag
                    .checked_mul(10)
                    .and_then(|v| v.checked_add(digit))
                    .ok_or_else(decimal_overflow_err)?;
                digits += 1;
                if seen_dot {
                    frac_digits += 1;
                }
                idx += 1;
            }
            b'.' => {
                if seen_dot {
                    return Err(invalid_decimal_str());
                }
                seen_dot = true;
                idx += 1;
            }
            b'e' | b'E' => {
                idx += 1;
                break;
            }
            _ => return Err(invalid_decimal_str()),
        }
    }

    if digits == 0 {
        return Err(invalid_decimal_str());
    }

    let exp = if idx < bytes.len() || bytes.last().is_some_and(|&b| b == b'e' || b == b'E') {
        parse_exponent(&bytes[idx..])?
    } else {
        0_i32
    };

    let net_scale = frac_digits.checked_sub(exp).ok_or_else(decimal_overflow_err)?;
    let (final_mag, scale) = if net_scale < 0 {
        let zeros = u8::try_from(-net_scale).map_err(|_e| decimal_overflow_err())?;
        let scaled = U256::from_u128(mag)
            .checked_mul_pow10(zeros)
            .ok_or_else(decimal_overflow_err)?;
        (scaled, 0_u8)
    } else {
        let scale_u8 = u8::try_from(net_scale).map_err(|_e| decimal_overflow_err())?;
        if scale_u8 > Decimal::MAX_SCALE {
            return Err(decimal_overflow_err());
        }
        (U256::from_u128(mag), scale_u8)
    };

    let mantissa = signed_from_u256(final_mag, sign)?;
    Decimal::new(mantissa, scale)
}

fn parse_exponent(bytes: &[u8]) -> Result<i32, DomainError> {
    if bytes.is_empty() {
        return Err(invalid_decimal_str());
    }
    let mut idx = 0;
    let exp_sign = match bytes[idx] {
        b'-' => {
            idx += 1;
            -1_i32
        }
        b'+' => {
            idx += 1;
            1_i32
        }
        _ => 1_i32,
    };
    let mut exp_digits = 0_usize;
    let mut exp_mag = 0_i32;
    while idx < bytes.len() {
        let byte = bytes[idx];
        if !byte.is_ascii_digit() {
            return Err(invalid_decimal_str());
        }
        exp_mag = exp_mag
            .checked_mul(10)
            .and_then(|v| v.checked_add(i32::from(byte - b'0')))
            .ok_or_else(decimal_overflow_err)?;
        exp_digits += 1;
        idx += 1;
    }
    if exp_digits == 0 {
        return Err(invalid_decimal_str());
    }
    exp_mag.checked_mul(exp_sign).ok_or_else(decimal_overflow_err)
}

/// Encodes `decimal` into a canonical 17-byte little-endian wire representation
/// (`[mantissa_le: 16 bytes][scale: 1 byte]`).
#[must_use]
pub(crate) const fn to_le_bytes(decimal: Decimal) -> [u8; 17] {
    let m = decimal.mantissa().to_le_bytes();
    [
        m[0], m[1], m[2], m[3], m[4], m[5], m[6], m[7],
        m[8], m[9], m[10], m[11], m[12], m[13], m[14], m[15],
        decimal.scale(),
    ]
}

/// Decodes a 17-byte little-endian wire representation into [`Decimal`].
///
/// # Errors
///
/// Returns [`ErrorKind::InvalidInput`] when `scale > Decimal::MAX_SCALE`.
pub(crate) const fn from_le_bytes(bytes: [u8; 17]) -> Result<Decimal, DomainError> {
    let mantissa = i128::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
    ]);
    Decimal::new(mantissa, bytes[16])
}
