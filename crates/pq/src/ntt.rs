//! ML-KEM field arithmetic and number-theoretic transform (FIPS 203).
//!
//! Coefficients live partially reduced as `i16`. Values stay in plain
//! form while twiddle factors stay in Montgomery form, so every layer
//! product is one Montgomery multiplication (multiply, shift, add
//! only) with no secret-dependent branch or index. Sums use Barrett
//! reduction while magnitudes stay below `8q`. Kernels return values
//! in `[0, q)`.
//!
//! The `const` tables below are derived from first principles
//! (`powmod` and bit reversal over `zeta = 17`); the unit tests pin
//! them against independent closed forms.
//!
//! # Examples
//!
//! ```
//! use orion_pq::ntt::{inv_ntt, ntt};
//!
//! let input = [1_i16; 256];
//! let round = inv_ntt(&ntt(&input));
//! assert_eq!(round, input, "transform round-trips");
//! ```

/// Field modulus `q` (FIPS 203 section 2).
pub const Q: i16 = 3329;

/// Same modulus in `u32` for `const` evaluation.
const Q32: u32 = 3329;

/// `q^-1 mod 2^16` (`3329 * -3327 + 169 * 2^16 = 1`).
const QINV: i16 = -3327;

/// `R = 2^16 mod q` (`65_536 = 19 * q + 2285`).
const R_MOD_Q32: u32 = 65_536 % Q32;

/// `128^-1` in Montgomery form for the inverse-transform scaling.
const INV128_MONT: u32 = mont_form(3303);

/// Barrett constant `V = floor((2^26 + q / 2) / q) = 20159`.
const BARRETT_V: i16 = 20159;

/// `R^2 mod q` for conversion into Montgomery form.
const R_SQUARED: i16 = 1353;

/// Powers `zeta^BitRev_7(i) * R mod q` for `i` in `0..128`.
const ZETAS_MONT: [u32; 128] = {
    let mut table = [0_u32; 128];
    let mut index = 0_usize;
    while index < 128 {
        let power = pow_mod(17, bit_rev7(index));
        table[index] = mont_form(power);
        index += 1;
    }
    table
};

/// Powers `zeta^{2 * BitRev_7(i) + 1} * R mod q` (pair moduli, FIPS 203).
const GAMMA_MONT: [u32; 128] = {
    let mut table = [0_u32; 128];
    let mut index = 0_usize;
    while index < 128 {
        let exponent = 2 * bit_rev7(index) + 1;
        table[index] = mont_form(pow_mod(17, exponent));
        index += 1;
    }
    table
};

/// Reverses the low 7 bits of `value`.
const fn bit_rev7(value: usize) -> usize {
    let mut out = 0_usize;
    let mut bit: u32 = 0;
    while bit < 7 {
        out = (out << 1) | ((value >> bit) & 1);
        bit += 1;
    }
    out
}

/// `base^exp mod q` by square and multiply.
const fn pow_mod(mut base: u32, mut exp: usize) -> u32 {
    let mut acc = 1_u32;
    base %= Q32;
    while exp > 0 {
        if exp & 1 == 1 {
            acc = (acc * base) % Q32;
        }
        base = (base * base) % Q32;
        exp >>= 1;
    }
    acc
}

/// Maps `value` into Montgomery form (`value * R mod q`).
const fn mont_form(value: u32) -> u32 {
    (value * R_MOD_Q32) % Q32
}

/// Loads a Montgomery table entry as a field element (below `q`).
pub(crate) fn zeta_at(table: &[u32; 128], position: usize) -> i16 {
    let raw = table[position];
    debug_assert!(raw < Q32, "zeta entry below modulus");
    i16::try_from(raw).unwrap_or(0)
}

/// Loads a pair modulus in Montgomery form.
pub(crate) fn gamma_at(position: usize) -> i16 {
    zeta_at(&GAMMA_MONT, position)
}

/// Sign-extends the low 16 bits of `value` into a full word.
fn low_half(value: i32) -> i16 {
    let extended = value.wrapping_shl(16).wrapping_shr(16);
    i16::try_from(extended).unwrap_or(0)
}

/// `value * R^-1 mod q` in `(-q, q)` for `|value| < q * 2^15`.
pub(crate) fn montgomery_reduce(value: i32) -> i16 {
    let factor = low_half(value).wrapping_mul(QINV);
    let shifted = (value - i32::from(factor) * i32::from(Q)) >> 16;
    i16::try_from(shifted).unwrap_or(0)
}

/// Converts `value` in `[0, q)` into Montgomery form.
pub(crate) fn to_montgomery(value: i16) -> i16 {
    montgomery_reduce(i32::from(value) * i32::from(R_SQUARED))
}

/// `left * right * R^-1 mod q` with one Montgomery-form operand.
pub(crate) fn field_mul(left: i16, right: i16) -> i16 {
    montgomery_reduce(i32::from(left) * i32::from(right))
}

/// High 16 bits of the product of two `i16` values.
fn mul_high(left: i16, right: i16) -> i16 {
    let product = i32::from(left) * i32::from(right);
    let high = product.wrapping_shr(16);
    i16::try_from(high).unwrap_or(0)
}

/// `value mod q` centered in `[-(q - 1) / 2, (q - 1) / 2]`.
pub(crate) fn barrett_reduce(value: i16) -> i16 {
    let estimate = mul_high(value, BARRETT_V)
        .wrapping_add(1 << 9)
        .wrapping_shr(10);
    value.wrapping_sub(estimate.wrapping_mul(Q))
}

/// Maps `value` in `(-q, q)` into `[0, q)` without branching.
pub(crate) fn canonicalize(value: i16) -> i16 {
    let mask = value.wrapping_shr(15);
    value.wrapping_add(mask & Q)
}

/// One forward layer over blocks of `2 * LEN` coefficients.
fn ntt_layer<const LEN: usize>(data: &mut [i16; 256], zeta: &mut usize) {
    let mut start = 0;
    while start < 256 {
        let factor = zeta_at(&ZETAS_MONT, *zeta);
        *zeta += 1;
        let mut offset = 0;
        while offset < LEN {
            let first = start + offset;
            let second = first + LEN;
            let product = field_mul(factor, data[second]);
            data[second] = data[first].wrapping_sub(product);
            data[first] = data[first].wrapping_add(product);
            offset += 1;
        }
        start += 2 * LEN;
    }
}

/// One inverse layer over blocks of `2 * LEN` coefficients.
///
/// Like the reference construction, the inverse traversal reuses the
/// same roots as the forward pass in mirrored order; the sign and the
/// final `128^-1` scaling absorb the transposition.
fn inv_ntt_layer<const LEN: usize>(data: &mut [i16; 256], zeta: &mut usize) {
    let mut start = 0;
    while start < 256 {
        let factor = zeta_at(&ZETAS_MONT, *zeta);
        *zeta -= 1;
        let mut offset = 0;
        while offset < LEN {
            let first = start + offset;
            let second = first + LEN;
            let sum = barrett_reduce(data[first].wrapping_add(data[second]));
            let diff = field_mul(factor, data[second].wrapping_sub(data[first]));
            data[first] = sum;
            data[second] = diff;
            offset += 1;
        }
        start += 2 * LEN;
    }
}

/// Forward number-theoretic transform (FIPS 203 algorithm 9).
#[must_use]
pub fn ntt(input: &[i16; 256]) -> [i16; 256] {
    let mut data = *input;
    let mut zeta = 1;
    ntt_layer::<128>(&mut data, &mut zeta);
    ntt_layer::<64>(&mut data, &mut zeta);
    ntt_layer::<32>(&mut data, &mut zeta);
    ntt_layer::<16>(&mut data, &mut zeta);
    ntt_layer::<8>(&mut data, &mut zeta);
    ntt_layer::<4>(&mut data, &mut zeta);
    ntt_layer::<2>(&mut data, &mut zeta);
    let mut out = [0_i16; 256];
    let mut position = 0;
    while position < 256 {
        out[position] = canonicalize(barrett_reduce(data[position]));
        position += 1;
    }
    out
}

/// Inverse number-theoretic transform (FIPS 203 algorithm 10).
#[must_use]
pub fn inv_ntt(input: &[i16; 256]) -> [i16; 256] {
    let mut data = *input;
    let mut zeta: usize = 127;
    inv_ntt_layer::<2>(&mut data, &mut zeta);
    inv_ntt_layer::<4>(&mut data, &mut zeta);
    inv_ntt_layer::<8>(&mut data, &mut zeta);
    inv_ntt_layer::<16>(&mut data, &mut zeta);
    inv_ntt_layer::<32>(&mut data, &mut zeta);
    inv_ntt_layer::<64>(&mut data, &mut zeta);
    inv_ntt_layer::<128>(&mut data, &mut zeta);
    let scale = i16::try_from(INV128_MONT).unwrap_or(0);
    let mut out = [0_i16; 256];
    let mut position = 0;
    while position < 256 {
        out[position] = canonicalize(field_mul(data[position], scale));
        position += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{BARRETT_V, INV128_MONT, Q, Q32, QINV, R_MOD_Q32, R_SQUARED};

    fn mod_q(value: i32) -> i16 {
        let modulus = i32::from(Q);
        let centered = value.rem_euclid(modulus);
        i16::try_from(centered).unwrap_or(0)
    }

    fn plain_of(montgomery: i16) -> i16 {
        mod_q(i32::from(super::field_mul(montgomery, 1)))
    }

    #[test]
    fn constants_match_closed_forms() {
        assert_eq!((i32::from(Q) * i32::from(QINV)) & 0xffff, 1, "q inverse");
        assert_eq!(Q, i16::try_from(Q32).unwrap_or(0), "modulus widths");
        assert_eq!(65_536 % Q32, R_MOD_Q32, "R mod q");
        assert_eq!(R_SQUARED, i16::try_from((R_MOD_Q32 * R_MOD_Q32) % Q32).unwrap_or(0), "R2");
        let unit = i16::try_from(R_MOD_Q32).unwrap_or(0);
        assert_eq!(plain_of(unit), 1, "R form wraps one");
        let inv_plain = plain_of(i16::try_from(INV128_MONT).unwrap_or(0));
        assert_eq!(128 * i32::from(inv_plain) % i32::from(Q), 1, "128 inverse");
        let barrett = ((1 << 26) + i32::from(Q) / 2) / i32::from(Q);
        assert_eq!(i16::try_from(barrett).unwrap_or(0), BARRETT_V, "barrett");
    }

    #[test]
    fn zeta_tables_hold_roots_of_unity() {
        assert_eq!(super::ZETAS_MONT[0], R_MOD_Q32, "zeta zero is one");
        assert_eq!(super::pow_mod(17, 128), Q32 - 1, "half order is -1");
        assert_eq!(super::pow_mod(17, 256), 1, "full order is 1");
        let mut root = 17_u32;
        for _ in 0..6 {
            root = (root * root) % Q32;
        }
        assert_eq!(root, 1729, "17^64 closed form");
        let first = super::zeta_at(&super::ZETAS_MONT, 1);
        assert_eq!(plain_of(first), 1729, "index one pins 17^64");
        let mut first = 0;
        while first < 128 {
            let plain = plain_of(super::zeta_at(&super::ZETAS_MONT, first));
            assert!((0..Q).contains(&plain), "range at {first}");
            let mut second = first + 1;
            while second < 128 {
                let other = plain_of(super::zeta_at(&super::ZETAS_MONT, second));
                assert_ne!(plain, other, "distinct at {first} {second}");
                second += 1;
            }
            first += 1;
        }
    }

    #[test]
    fn montgomery_matches_naive_mod_on_strided_domain() {
        let bound = i32::from(Q) << 15;
        let mut value = -bound + 1;
        while value < bound {
            let reduced = super::montgomery_reduce(value);
            assert!(reduced > -Q && reduced < Q, "range for {value}");
            assert_eq!(
                mod_q(i32::from(reduced) << 16),
                mod_q(value),
                "montgomery for {value}"
            );
            value += 97;
        }
    }

    #[test]
    fn barrett_is_exhaustive_over_i16() {
        let mut raw = i32::from(i16::MIN);
        while raw <= i32::from(i16::MAX) {
            let value = i16::try_from(raw).unwrap_or(0);
            let reduced = super::barrett_reduce(value);
            assert_eq!(mod_q(i32::from(reduced)), mod_q(i32::from(value)), "{value}");
            assert!(reduced.abs() <= (Q - 1) / 2, "centered {value}");
            raw += 1;
        }
    }

    #[test]
    fn transform_matches_schoolbook_definition() {
        let modulus = i64::from(Q);
        let mut input = [0_i16; 256];
        let mut state = 0x243f_6a88_85a3_08d3_u64;
        for slot in &mut input {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            *slot = i16::try_from((state >> 33) % 3329).unwrap_or(0);
        }
        let fast = super::ntt(&input);
        for pair in 0..128 {
            let exponent = 2 * super::bit_rev7(pair) + 1;
            let gamma = i64::from(super::pow_mod(17, exponent));
            let mut power = 1_i64;
            let mut even = 0_i64;
            let mut odd = 0_i64;
            for half in 0..128 {
                even += i64::from(input[2 * half]) * power;
                odd += i64::from(input[2 * half + 1]) * power;
                power = (power * gamma) % modulus;
            }
            assert_eq!(
                fast[2 * pair],
                i16::try_from(even.rem_euclid(modulus)).unwrap_or(0),
                "even at {pair}"
            );
            assert_eq!(
                fast[2 * pair + 1],
                i16::try_from(odd.rem_euclid(modulus)).unwrap_or(0),
                "odd at {pair}"
            );
        }
    }

    #[test]
    fn transform_round_trip_on_pseudorandom_input() {
        let modulus = u64::from(u16::try_from(Q).unwrap_or(0));
        let mut state = 0x243f_6a88_85a3_08d3_u64;
        let mut input = [0_i16; 256];
        for slot in &mut input {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            *slot = i16::try_from((state >> 33) % modulus).unwrap_or(0);
        }
        assert_eq!(super::inv_ntt(&super::ntt(&input)), input, "round-trip");
    }

    #[test]
    fn transform_is_linear_over_addition() {
        let first = [100_i16; 256];
        let second = [200_i16; 256];
        let mut sum = [0_i16; 256];
        for index in 0..256 {
            sum[index] = first[index].wrapping_add(second[index]);
        }
        let lhs = super::ntt(&sum);
        let rhs_a = super::ntt(&first);
        let rhs_b = super::ntt(&second);
        for index in 0..256 {
            let expected = mod_q(i32::from(rhs_a[index]) + i32::from(rhs_b[index]));
            assert_eq!(lhs[index], expected, "linearity at {index}");
        }
    }
}
