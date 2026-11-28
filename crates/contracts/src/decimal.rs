//! Fixed-point decimal (`mantissa * 10^-scale`) with checked arithmetic.

use core::fmt;

use crate::error::{DomainError, ErrorKind};

/// Fixed-point decimal (`mantissa * 10^-scale`) with checked arithmetic.
///
/// Guards against `i128::MIN` negation overflow and scale overflow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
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

    /// Returns the signed 128-bit mantissa.
    pub const fn mantissa(self) -> i128 {
        self.mantissa
    }

    /// Returns the base-10 scale (`0..=38`).
    pub const fn scale(self) -> u8 {
        self.scale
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

const fn decimal_overflow_err() -> DomainError {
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
