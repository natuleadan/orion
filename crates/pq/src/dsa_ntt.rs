//! ML-DSA field arithmetic and number-theoretic transform (FIPS 204).
//!
//! Field modulus is `q = 8380417` with signed 32-bit coefficients.
//! Addition and subtraction assume inputs in `[0, q)` and return
//! `[0, q)` through branchless selects; every product goes through one
//! Montgomery reduction (multiply, shift, add only), so no
//! secret-dependent branch or index ever appears. Twiddle factors live
//! in Montgomery form and the inverse traversal uses their negations in
//! mirrored order. Kernels return `[0, q)`.
//!
//! # Examples
//!
//! ```
//! use orion_pq::dsa_ntt::{inv_ntt, ntt};
//!
//! let input = [1_i32; 256];
//! assert_eq!(inv_ntt(&ntt(&input)), input, "round-trip");
//! ```

/// Field modulus `q` (FIPS 204 section 2).
pub const Q: i32 = 8_380_417;

/// Same modulus in `u64` for `const` evaluation.
const Q64: u64 = 8_380_417;

/// `q^-1 mod 2^32` (`q * QINV = 1 + 283 * 2^32`).
const QINV: i64 = 58_728_449;

/// `R = 2^32 mod q`.
const R_MOD_Q64: u64 = (1_u64 << 32) % Q64;

/// `128^-1` in Montgomery form for the inverse-transform scaling.
const INV256_MONT: u64 = mont_form(8_347_681);

/// Powers `zeta^BitRev_8(i) * R mod q`, with index zero left as zero.
const ZETAS_MONT: [u64; 256] = {
    let mut table = [0_u64; 256];
    let mut index = 0_usize;
    while index < 256 {
        if index > 0 {
            table[index] = mont_form(pow_mod(1753, bit_rev8(index)));
        }
        index += 1;
    }
    table
};

/// Negated roots for the inverse traversal (`q - z`, zero stays zero).
const ZETAS_NEG_MONT: [u64; 256] = {
    let mut table = [0_u64; 256];
    let mut index = 0_usize;
    while index < 256 {
        let entry = ZETAS_MONT[index];
        table[index] = if entry == 0 { 0 } else { Q64 - entry };
        index += 1;
    }
    table
};

/// Reverses the low 8 bits of `value`.
const fn bit_rev8(value: usize) -> usize {
    let mut out = 0_usize;
    let mut bit: u32 = 0;
    while bit < 8 {
        out = (out << 1) | ((value >> bit) & 1);
        bit += 1;
    }
    out
}

/// `base^exp mod q` by square and multiply.
const fn pow_mod(mut base: u64, mut exp: usize) -> u64 {
    let mut acc = 1_u64;
    base %= Q64;
    while exp > 0 {
        if exp & 1 == 1 {
            acc = (acc * base) % Q64;
        }
        base = (base * base) % Q64;
        exp >>= 1;
    }
    acc
}

/// Maps `value` into Montgomery form (`value * R mod q`).
const fn mont_form(value: u64) -> u64 {
    (value * R_MOD_Q64) % Q64
}

/// Loads a table entry as a field element (entries stay below `q`).
fn zeta_at(table: &[u64; 256], position: usize) -> i32 {
    let raw = table[position];
    debug_assert!(raw < Q64, "zeta entry below modulus");
    i32::try_from(raw).unwrap_or(0)
}

/// Sign-extends the low 32 bits of `value` into a full word.
fn low_half(value: i64) -> i64 {
    value.wrapping_shl(32).wrapping_shr(32)
}

/// `value * R^-1 mod q` in `(-q, q)` for `|value| < q * 2^32`.
pub(crate) fn montgomery_reduce(value: i64) -> i32 {
    let low = low_half(value).wrapping_mul(QINV);
    let factor = low.wrapping_shl(32).wrapping_shr(32);
    let shifted = (value - factor.wrapping_mul(i64::from(Q))) >> 32;
    i32::try_from(shifted).unwrap_or(0)
}

/// `left * right * R^-1 mod q` in `[0, q)`, one operand Montgomery-form.
pub(crate) fn field_mul(left: i32, right: i32) -> i32 {
    canonicalize(montgomery_reduce(i64::from(left) * i64::from(right)))
}

/// `(left + right) mod q` in `[0, q)` for inputs in `[0, q)`.
fn add_mod(left: i32, right: i32) -> i32 {
    let sum = left.wrapping_add(right);
    let over = sum.wrapping_sub(Q);
    let mask = over.wrapping_shr(31);
    over.wrapping_add(mask & Q)
}

/// `(left - right) mod q` in `[0, q)` for inputs in `[0, q)`.
fn sub_mod(left: i32, right: i32) -> i32 {
    canonicalize(left.wrapping_sub(right))
}

/// Maps `value` in `(-q, q)` into `[0, q)` without branching.
pub(crate) fn canonicalize(value: i32) -> i32 {
    let mask = value.wrapping_shr(31);
    value.wrapping_sub(mask & Q.wrapping_neg())
}

/// Reduces `value` with `|value| < 9 * q` into `[0, q)` in fixed work.
///
/// Each round moves toward range by exactly `q` when outside it and is
/// a fixed point inside; nine rounds always suffice from the bound.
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

/// `R^2 mod q`, for lifting into Montgomery form.
const R_SQUARED: i64 = 2_365_951;

/// Converts `value` in `[0, q)` into Montgomery form.
pub(crate) fn to_montgomery(value: i32) -> i32 {
    montgomery_reduce(i64::from(value) * R_SQUARED)
}

/// One forward layer over blocks of `2 * LEN` coefficients.
fn ntt_layer<const LEN: usize>(data: &mut [i32; 256], zeta: &mut usize) {
    let mut start = 0;
    while start < 256 {
        *zeta += 1;
        let factor = zeta_at(&ZETAS_MONT, *zeta);
        let mut offset = 0;
        while offset < LEN {
            let first = start + offset;
            let second = first + LEN;
            let product = field_mul(factor, data[second]);
            data[second] = sub_mod(data[first], product);
            data[first] = add_mod(data[first], product);
            offset += 1;
        }
        start += 2 * LEN;
    }
    let mut position = 0;
    while position < 256 {
        data[position] = finish(data[position]);
        position += 1;
    }
}

/// One inverse layer over blocks of `2 * LEN` coefficients.
fn inv_ntt_layer<const LEN: usize>(data: &mut [i32; 256], zeta: &mut usize) {
    let mut start = 0;
    while start < 256 {
        *zeta -= 1;
        let factor = zeta_at(&ZETAS_NEG_MONT, *zeta);
        let mut offset = 0;
        while offset < LEN {
            let first = start + offset;
            let second = first + LEN;
            let held = data[first];
            data[first] = add_mod(held, data[second]);
            data[second] = field_mul(factor, sub_mod(held, data[second]));
            offset += 1;
        }
        start += 2 * LEN;
    }
    let mut position = 0;
    while position < 256 {
        data[position] = finish(data[position]);
        position += 1;
    }
}

/// Forward number-theoretic transform (FIPS 204 algorithm 41).
///
/// Inputs must already lie in `[0, q)`.
#[must_use]
pub fn ntt(input: &[i32; 256]) -> [i32; 256] {
    let mut data = *input;
    let mut zeta = 0;
    ntt_layer::<128>(&mut data, &mut zeta);
    ntt_layer::<64>(&mut data, &mut zeta);
    ntt_layer::<32>(&mut data, &mut zeta);
    ntt_layer::<16>(&mut data, &mut zeta);
    ntt_layer::<8>(&mut data, &mut zeta);
    ntt_layer::<4>(&mut data, &mut zeta);
    ntt_layer::<2>(&mut data, &mut zeta);
    ntt_layer::<1>(&mut data, &mut zeta);
    let mut out = [0_i32; 256];
    let mut position = 0;
    while position < 256 {
        out[position] = canonicalize(data[position]);
        position += 1;
    }
    out
}

/// Inverse number-theoretic transform (FIPS 204 algorithm 42).
///
/// Inputs must already lie in `[0, q)`.
#[must_use]
pub fn inv_ntt(input: &[i32; 256]) -> [i32; 256] {
    let mut data = *input;
    let mut zeta: usize = 256;
    inv_ntt_layer::<1>(&mut data, &mut zeta);
    inv_ntt_layer::<2>(&mut data, &mut zeta);
    inv_ntt_layer::<4>(&mut data, &mut zeta);
    inv_ntt_layer::<8>(&mut data, &mut zeta);
    inv_ntt_layer::<16>(&mut data, &mut zeta);
    inv_ntt_layer::<32>(&mut data, &mut zeta);
    inv_ntt_layer::<64>(&mut data, &mut zeta);
    inv_ntt_layer::<128>(&mut data, &mut zeta);
    let scale = i32::try_from(INV256_MONT).unwrap_or(0);
    let mut out = [0_i32; 256];
    let mut position = 0;
    while position < 256 {
        out[position] = field_mul(data[position], scale);
        position += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{Q, Q64, QINV, R_MOD_Q64};

    fn mod_q(value: i64) -> i32 {
        i32::try_from(value.rem_euclid(i64::from(Q))).unwrap_or(0)
    }

    fn plain_of(montgomery: i32) -> i32 {
        mod_q(i64::from(super::montgomery_reduce(i64::from(montgomery))))
    }

    #[test]
    fn constants_match_closed_forms() {
        assert_eq!((i64::from(Q) * QINV) & 0xffff_ffff, 1, "q inverse");
        assert_eq!(Q, 8_380_417, "modulus value");
        assert_eq!(Q64, 8_380_417, "modulus width");
        assert_eq!(R_MOD_Q64, 4_193_792, "R mod q");
        assert_eq!((R_MOD_Q64 * R_MOD_Q64) % Q64, 2_365_951, "R squared");
        assert_eq!(super::pow_mod(1753, 256), Q64 - 1, "half order is -1");
        assert_eq!(super::pow_mod(1753, 512), 1, "full order is 1");
        assert_eq!(mod_q(i64::from(super::montgomery_reduce(4_193_792_i64))), 1, "R wraps one");
        let inv_plain = plain_of(i32::try_from(super::INV256_MONT).unwrap_or(0));
        assert_eq!((256_i64 * i64::from(inv_plain)) % i64::from(Q), 1, "256 inverse");
    }

    #[test]
    fn zeta_tables_hold_roots_of_unity() {
        assert_eq!(super::ZETAS_MONT[0], 0, "index zero stays zero");
        let mut root = 1753_u64;
        for _ in 0..6 {
            root = (root * root) % Q64;
        }
        assert_eq!(root, super::pow_mod(1753, 64), "square chain");
        let half = (root * root) % Q64;
        let first = super::zeta_at(&super::ZETAS_MONT, 1);
        assert_eq!(plain_of(first), i32::try_from(half).unwrap_or(0), "index one");
        let mut index = 1;
        while index < 256 {
            let plain = plain_of(super::zeta_at(&super::ZETAS_MONT, index));
            assert!((0..Q).contains(&plain), "range at {index}");
            index += 1;
        }
    }

    #[test]
    fn montgomery_matches_naive_mod_on_strided_domain() {
        let bound = i64::from(Q) << 20;
        let mut value = -bound + 1;
        while value < bound {
            let reduced = super::montgomery_reduce(value);
            assert!(reduced > -Q && reduced < Q, "range for {value}");
            assert_eq!(
                mod_q(i64::from(reduced) << 32),
                mod_q(value),
                "montgomery for {value}"
            );
            value += 65537;
        }
    }

    #[test]
    fn add_sub_cancel_and_saturate() {
        assert_eq!(super::add_mod(Q - 1, Q - 1), Q - 2, "wrap");
        assert_eq!(super::add_mod(0, 0), 0, "zero");
        assert_eq!(super::sub_mod(0, Q - 1), 1, "borrow");
        assert_eq!(super::sub_mod(Q - 1, Q - 1), 0, "cancel");
        assert_eq!(super::canonicalize(-1), Q - 1, "negative");
        assert_eq!(super::canonicalize(Q - 1), Q - 1, "identity");
    }

    #[test]
    fn transform_round_trip_on_pseudorandom_input() {
        let modulus = Q64;
        let mut state = 0x243f_6a88_85a3_08d3_u64;
        let mut input = [0_i32; 256];
        for slot in &mut input {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            *slot = i32::try_from((state >> 33) % modulus).unwrap_or(0);
        }
        assert!(input.iter().all(|v| (0..Q).contains(v)), "canonical input");
        assert_eq!(super::inv_ntt(&super::ntt(&input)), input, "round-trip");
    }

    #[test]
    fn transform_is_linear_over_addition() {
        let first = [100_i32; 256];
        let second = [200_i32; 256];
        let sum: [i32; 256] = core::array::from_fn(|i| super::add_mod(first[i], second[i]));
        let lhs = super::ntt(&sum);
        let rhs_a = super::ntt(&first);
        let rhs_b = super::ntt(&second);
        for index in 0..256 {
            let expected = mod_q(i64::from(rhs_a[index]) + i64::from(rhs_b[index]));
            assert_eq!(lhs[index], expected, "linearity at {index}");
        }
    }
}
