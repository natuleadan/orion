//! Safe `#![no_std]` IEEE-754 floating-point math helpers (`ln`, `exp`, `pow2_neg`).

const LN2: f64 = core::f64::consts::LN_2;

/// Natural logarithm `ln(x)` for positive finite `x > 0.0` (`no_std`, pure safe Rust).
#[must_use]
pub(crate) fn ln_f64(x: f64) -> f64 {
    if !x.is_finite() || x <= 0.0 {
        return f64::NAN;
    }
    let bits = x.to_bits();
    let exp_raw = i32::try_from((bits >> 52) & 0x7ff).unwrap_or(1023);
    let exp = exp_raw - 1023;
    // Normalize mantissa into `[1.0, 2.0)`.
    let mant_bits = (bits & 0x000f_ffff_ffff_ffff) | (1023_u64 << 52);
    let m = f64::from_bits(mant_bits);
    // `ln(m) = 2 * (y + y^3/3 + y^5/5 + ...)` where `y = (m - 1) / (m + 1)` in `[0, 1/3)`.
    let y = (m - 1.0) / (m + 1.0);
    let y2 = y * y;
    let mut term = y;
    let mut sum = y;
    let mut denom = 3.0_f64;
    for _ in 0..10 {
        term *= y2;
        sum += term / denom;
        denom += 2.0;
    }
    f64::from(exp) * LN2 + 2.0 * sum
}

/// Computes `2.0^(-k)` accurately for `0 <= k <= 64` using IEEE-754 exponent construction.
#[must_use]
pub(crate) fn pow2_neg_f64(k: u8) -> f64 {
    let shift = u64::from(k.min(64));
    let exp_bits = (1023_u64.saturating_sub(shift)) << 52;
    f64::from_bits(exp_bits)
}

/// Converts a positive `f64` ceiling into `usize` safely without `as` casts.
#[must_use]
pub(crate) fn ceil_to_usize(value: f64) -> usize {
    if !value.is_finite() || value <= 0.0 {
        return 0;
    }
    // Extract integer value from IEEE-754 mantissa + exponent for values `< 2^52`.
    let bits = value.to_bits();
    let exp_raw = i32::try_from((bits >> 52) & 0x7ff).unwrap_or(0);
    let exp = exp_raw - 1023;
    if exp < 0 {
        return 1;
    }
    if exp >= 52 {
        return usize::MAX;
    }
    let mant = (bits & 0x000f_ffff_ffff_ffff) | (1_u64 << 52);
    let shift = u32::try_from(52 - exp).unwrap_or(0);
    let whole = mant >> shift;
    let has_frac = shift > 0 && (mant & ((1_u64 << shift) - 1)) != 0;
    let rounded = if has_frac { whole.saturating_add(1) } else { whole };
    usize::try_from(rounded).unwrap_or(usize::MAX)
}

#[cfg(test)]
mod tests {
    use super::{ceil_to_usize, ln_f64, pow2_neg_f64};

    #[test]
    fn ln_and_pow2_neg_match_known_constants() {
        assert!((ln_f64(1.0)).abs() < 1e-12);
        assert!((ln_f64(core::f64::consts::E) - 1.0).abs() < 1e-11);
        assert!((ln_f64(0.01) + 4.605_170_185_988_091).abs() < 1e-10);
        assert!((pow2_neg_f64(0) - 1.0).abs() < 1e-12);
        assert!((pow2_neg_f64(3) - 0.125).abs() < 1e-12);
        assert_eq!(ceil_to_usize(0.01), 1);
        assert_eq!(ceil_to_usize(42.0), 42);
        assert_eq!(ceil_to_usize(42.1), 43);
    }
}
