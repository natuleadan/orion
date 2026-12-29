//! IEEE 754 binary16 (`f16`) bit-level conversion for RFC 8949 §4.2 deterministic CBOR
//! (`#![no_std]`, zero `as` casts).

/// Canonical RFC 8949 quiet NaN encoded as IEEE 754 `f16` (`0x7e00`).
pub const CANONICAL_F16_NAN: u16 = 0x7e00;

/// Widens a 16-bit half-precision float bit pattern to `f64` with full fidelity.
#[must_use]
pub fn f16_to_f64(bits: u16) -> f64 {
    let sign = u64::from(bits >> 15) << 63;
    let exp = u32::from((bits >> 10) & 0x1f);
    let frac = u64::from(bits & 0x03ff);

    let f64_bits = if exp == 0 {
        if frac == 0 {
            sign
        } else {
            // Subnormal f16: normalize into f64 exponent.
            let mut mant = frac;
            let mut shift = 0_u32;
            while (mant & 0x0400) == 0 {
                mant <<= 1;
                shift += 1;
            }
            let f64_exp = u64::from(1023 - 14 - shift);
            sign | (f64_exp << 52) | ((mant & 0x03ff) << 42)
        }
    } else if exp == 31 {
        if frac == 0 {
            sign | (0x7ff_u64 << 52)
        } else {
            // Quiet NaN
            sign | (0x7ff_u64 << 52) | (1_u64 << 51) | (frac << 42)
        }
    } else {
        let f64_exp = u64::from(exp + (1023 - 15));
        sign | (f64_exp << 52) | (frac << 42)
    };
    f64::from_bits(f64_bits)
}

/// Tries to pack `val` into a half-precision 16-bit float without precision loss.
///
/// Returns `Some(CANONICAL_F16_NAN)` for any NaN per RFC 8949 §4.2.1.
#[must_use]
pub fn f64_to_f16_exact(val: f64) -> Option<u16> {
    if val.is_nan() {
        return Some(CANONICAL_F16_NAN);
    }
    let bits = val.to_bits();
    let sign = u16::try_from((bits >> 63) & 1).unwrap_or(0) << 15;
    let exp_raw = u32::try_from((bits >> 52) & 0x7ff).unwrap_or(0);
    let mant = bits & 0x000f_ffff_ffff_ffff;

    if exp_raw == 0 {
        return if mant == 0 { Some(sign) } else { None };
    }
    if exp_raw == 0x7ff {
        return if mant == 0 { Some(sign | 0x7c00) } else { Some(CANONICAL_F16_NAN) };
    }

    let unbiased = i32::try_from(exp_raw).unwrap_or(0) - 1023;
    if unbiased > 15 {
        return None;
    }
    if unbiased >= -14 {
        // Normal f16: lower 42 mantissa bits must be zero for exactness.
        if (mant & ((1_u64 << 42) - 1)) != 0 {
            return None;
        }
        let f16_exp = u16::try_from(unbiased + 15).ok()?;
        let f16_mant = u16::try_from(mant >> 42).ok()?;
        return Some(sign | (f16_exp << 10) | f16_mant);
    }
    if unbiased >= -24 {
        // Subnormal f16: implicit leading 1 shifted right.
        let shift = u32::try_from(-14 - unbiased).ok()?;
        let full_mant = mant | (1_u64 << 52);
        let drop_bits = 42 + shift;
        if (full_mant & ((1_u64 << drop_bits) - 1)) != 0 {
            return None;
        }
        let f16_mant = u16::try_from(full_mant >> drop_bits).ok()?;
        return Some(sign | f16_mant);
    }
    None
}

/// Preferred RFC 8949 §4.2.1 float wire representation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PreferredFloat {
    /// 16-bit IEEE 754 binary16 (`0xf9`).
    F16(u16),
    /// 32-bit IEEE 754 binary32 (`0xfa`).
    F32(u32),
    /// 64-bit IEEE 754 binary64 (`0xfb`).
    F64(u64),
}

/// Selects the shortest exact RFC 8949 §4.2.1 float encoding (`f16` < `f32` < `f64`).
#[must_use]
pub fn select_preferred_float(val: f64) -> PreferredFloat {
    if let Some(h) = f64_to_f16_exact(val) {
        return PreferredFloat::F16(h);
    }
    let bits = val.to_bits();
    let sign = u32::try_from((bits >> 63) & 1).unwrap_or(0) << 31;
    let exp_raw = u32::try_from((bits >> 52) & 0x7ff).unwrap_or(0);
    let mant = bits & 0x000f_ffff_ffff_ffff;
    let unbiased = i32::try_from(exp_raw).unwrap_or(0) - 1023;
    if (-126..=127).contains(&unbiased) && (mant & ((1_u64 << 29) - 1)) == 0 {
        let f32_exp = u32::try_from(unbiased + 127).unwrap_or(0);
        let f32_mant = u32::try_from(mant >> 29).unwrap_or(0);
        return PreferredFloat::F32(sign | (f32_exp << 23) | f32_mant);
    }
    if (-149..=-127).contains(&unbiased)
        && let Ok(shift) = u32::try_from(-126 - unbiased)
    {
        let drop_bits = 29 + shift;
        let full_mant = mant | (1_u64 << 52);
        if (full_mant & ((1_u64 << drop_bits) - 1)) == 0
            && let Ok(f32_mant) = u32::try_from(full_mant >> drop_bits)
        {
            return PreferredFloat::F32(sign | f32_mant);
        }
    }
    PreferredFloat::F64(bits)
}

#[cfg(test)]
mod tests {
    use super::{
        CANONICAL_F16_NAN, PreferredFloat, f16_to_f64, f64_to_f16_exact, select_preferred_float,
    };

    #[test]
    fn exhaustive_all_65536_f16_values_round_trip() {
        for raw in 0_u16..=u16::MAX {
            let as_f64 = f16_to_f64(raw);
            let back = f64_to_f16_exact(as_f64).expect("every f16 is exact in f64");
            if as_f64.is_nan() {
                assert_eq!(back, CANONICAL_F16_NAN);
            } else {
                assert_eq!(back, raw, "mismatch for f16 0x{raw:04x}");
            }
        }
    }

    #[test]
    fn prefers_f32_for_exact_subnormal_f32_values() {
        for sub_bits in [0x0000_0001_u32, 0x0040_0000_u32, 0x8000_0001_u32] {
            let val = f64::from(f32::from_bits(sub_bits));
            assert_eq!(select_preferred_float(val), PreferredFloat::F32(sub_bits));
        }
    }
}
