//! High-order and low-order bit decomposition and hints (FIPS 204 §7.4).
//!
//! All routines work on one coefficient at a time and return plain integers.
//! `power2round` compresses public-key coefficients, while
//! `decompose`, `make_hint` and `use_hint` let a verifier recover the
//! commitment from the compressed key. `gamma2` here belongs to ML-DSA-65.

use crate::dsa_ntt::Q;

/// Number of dropped public-key bits (`d` in FIPS 204 table 1).
pub(crate) const D: u32 = 13;
/// Rounding range `gamma2 = (q - 1) / 32` for ML-DSA-65.
pub(crate) const GAMMA2: i32 = (Q - 1) / 32;
/// Rounding modulus `alpha = 2 * gamma2` (a divisor of `q - 1`).
pub(crate) const ALPHA: i32 = 2 * GAMMA2;
/// Number of rounding classes `(q - 1) / alpha`.
const CLASSES: i32 = (Q - 1) / ALPHA;

/// Centered representative of `value` modulo `modulus`.
fn centered(value: i32, modulus: i32) -> i32 {
    let reduced = value.rem_euclid(modulus);
    if reduced > modulus / 2 {
        reduced - modulus
    } else {
        reduced
    }
}

/// Splits `value` into `(high, low)` with `value = high * 2^d + low`.
///
/// The low part is centered, the high part is in `[0, 2^10]`.
#[must_use]
pub(crate) fn power2round(value: i32) -> (i32, i32) {
    let plus = value.rem_euclid(Q);
    let low = centered(plus, 1 << D);
    ((plus - low) >> D, low)
}

/// Splits `value` into `(high, low)` with `value = high * alpha + low`.
///
/// The special case `high = CLASSES` is folded into `(0, low - 1)` as
/// required by FIPS 204 algorithm 36.
#[must_use]
pub(crate) fn decompose(value: i32) -> (i32, i32) {
    let plus = value.rem_euclid(Q);
    let low = centered(plus, ALPHA);
    if plus - low == Q - 1 {
        (0, low - 1)
    } else {
        ((plus - low) / ALPHA, low)
    }
}

/// High part of [`decompose`].
#[must_use]
pub(crate) fn high_bits(value: i32) -> i32 {
    decompose(value).0
}

/// Low part of [`decompose`].
#[must_use]
pub(crate) fn low_bits(value: i32) -> i32 {
    decompose(value).1
}

/// Reports whether adding `offset` changes the high bits of `value`.
#[must_use]
pub(crate) fn make_hint(offset: i32, value: i32) -> bool {
    high_bits(value) != high_bits(value + offset)
}

/// Reconstructs the high bits of `value` using a hint bit.
#[must_use]
pub(crate) fn use_hint(hint: u8, value: i32) -> i32 {
    let (high, low) = decompose(value);
    if hint == 0 {
        return high;
    }
    if low > 0 {
        (high + 1) % CLASSES
    } else {
        (high + CLASSES - 1) % CLASSES
    }
}

#[cfg(test)]
mod tests {
    use super::{ALPHA, CLASSES, D, GAMMA2, Q, decompose, high_bits, low_bits, make_hint, power2round, use_hint};

    fn sample(index: usize) -> i32 {
        let mut state = index.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        state ^= state >> 30;
        let wide = i64::try_from(state).unwrap_or(0);
        i32::try_from(wide.rem_euclid(i64::from(Q))).unwrap_or(0)
    }

    #[test]
    fn constants_match_fips_table() {
        assert_eq!(D, 13, "dropped bits");
        assert_eq!(GAMMA2, 261_888, "gamma2");
        assert_eq!(ALPHA, 523_776, "alpha");
        assert_eq!(CLASSES, 16, "classes");
    }

    #[test]
    fn power2round_reconstructs_modulo_q() {
        for index in 0..2048 {
            let value = sample(index);
            let (high, low) = power2round(value);
            let rebuilt = (i64::from(high) * (1_i64 << D) + i64::from(low)).rem_euclid(i64::from(Q));
            assert_eq!(rebuilt, i64::from(value), "rebuild at {index}");
            assert!(low > -(1 << (D - 1)) && low <= (1 << (D - 1)), "centered low at {index}");
        }
    }

    #[test]
    fn decompose_reconstructs_and_avoids_wrap_class() {
        for index in 0..4096 {
            let value = sample(index);
            let (high, low) = decompose(value);
            let rebuilt = (i64::from(high) * i64::from(ALPHA) + i64::from(low)).rem_euclid(i64::from(Q));
            assert_eq!(rebuilt, i64::from(value), "rebuild at {index}");
            assert!((0..CLASSES).contains(&high), "class range at {index}");
            assert!(low > -ALPHA / 2 && low <= ALPHA / 2, "centered low at {index}");
            assert_eq!(high_bits(value), high, "high agreement at {index}");
            assert_eq!(low_bits(value), low, "low agreement at {index}");
        }
    }

    #[test]
    fn hint_recovers_high_bits_for_small_offsets() {
        for index in 0..2048 {
            let value = sample(index);
            let offset = i32::try_from(index % 33).unwrap_or(0) - 16;
            let hint = make_hint(offset, value);
            let target = high_bits(value + offset);
            assert_eq!(use_hint(u8::from(hint), value), target, "hint at {index}");
        }
    }

    #[test]
    fn special_top_class_is_folded() {
        let edge = Q - 1;
        assert_eq!(decompose(edge), (0, -1), "top class folds to low minus one");
        assert_eq!(decompose(0), (0, 0), "zero stays zero");
    }
}
