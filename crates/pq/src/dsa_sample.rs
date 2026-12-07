//! Pseudorandom sampling for ML-DSA (FIPS 204 §7.3).
//!
//! Rejection sampling from SHAKE128 builds the NTT-domain matrix, SHAKE256
//! builds the short secrets and masks, and the ball sampler derives the
//! sparse challenge from its compressed hash. Every routine is streaming:
//! the XOF state is never rewound or re-keyed between calls.

use crate::dsa_ntt::Q;
use crate::dsa_poly::{DsaPoly, NttDsaPoly};
use crate::shake::{Shake128, Shake256};

/// Dimension of the ML-DSA-65 matrix (`k` rows).
pub(crate) const K: usize = 6;
/// Dimension of the ML-DSA-65 matrix (`l` columns).
pub(crate) const L: usize = 5;
/// Secret coefficient bound `eta` for ML-DSA-65.
pub(crate) const ETA: i32 = 4;
/// Mask coefficient radius `gamma1` for ML-DSA-65.
pub(crate) const GAMMA1: i32 = 1 << 19;
/// Challenge Hamming weight `tau` for ML-DSA-65.
pub(crate) const TAU: usize = 49;

/// Samples one coefficient from three bytes (FIPS 204 algorithm 14).
fn coeff_from_three_bytes(first: u8, second: u8, third: u8) -> Option<i32> {
    let value = i32::from(first)
        + 256 * i32::from(second)
        + 65_536 * i32::from(third & 0x7f);
    (value < Q).then_some(value)
}

/// Samples one coefficient from a half byte (FIPS 204 algorithm 15).
fn coeff_from_half_byte(byte: u8, eta: i32) -> Option<i32> {
    if eta == 4 && byte < 9 {
        Some(4 - i32::from(byte))
    } else if eta == 2 && byte < 15 {
        Some(2 - i32::from(byte % 5))
    } else {
        None
    }
}

/// Uniform NTT-domain polynomial from a 34-byte seed (algorithm 30).
#[must_use]
pub(crate) fn rej_ntt_poly(seed: &[u8; 34]) -> NttDsaPoly {
    let mut sponge = Shake128::new();
    sponge.absorb(seed);
    let mut coefficients = [0_i32; 256];
    let mut written = 0;
    while written < 256 {
        let mut bytes = [0_u8; 3];
        sponge.squeeze(&mut bytes);
        if let Some(value) = coeff_from_three_bytes(bytes[0], bytes[1], bytes[2]) {
            coefficients[written] = value;
            written += 1;
        }
    }
    NttDsaPoly::from_coefficients(coefficients)
}

/// Bounded polynomial from a 66-byte seed (algorithm 31).
#[must_use]
pub(crate) fn rej_bounded_poly(seed: &[u8; 66], eta: i32) -> DsaPoly {
    let mut sponge = Shake256::new();
    sponge.absorb(seed);
    let mut coefficients = [0_i32; 256];
    let mut written = 0;
    while written < 256 {
        let mut byte = [0_u8; 1];
        sponge.squeeze(&mut byte);
        let low = coeff_from_half_byte(byte[0] & 0x0f, eta);
        let high = coeff_from_half_byte(byte[0] >> 4, eta);
        if let Some(value) = low {
            coefficients[written] = value;
            written += 1;
        }
        if written < 256 {
            if let Some(value) = high {
                coefficients[written] = value;
                written += 1;
            }
        }
    }
    DsaPoly::from_coefficients(coefficients)
}

/// Expands the public seed into the `k x l` NTT-domain matrix (algorithm 32).
#[expect(clippy::large_stack_arrays, reason = "fixed six-by-five matrix is the protocol shape")]
#[must_use]
pub(crate) fn expand_a(rho: &[u8; 32]) -> [[NttDsaPoly; L]; K] {
    let mut matrix = [[NttDsaPoly::zero(); L]; K];
    for (row, matrix_row) in matrix.iter_mut().enumerate() {
        for (column, slot) in matrix_row.iter_mut().enumerate() {
            let mut seed = [0_u8; 34];
            seed[..32].copy_from_slice(rho);
            seed[32] = u8::try_from(column).unwrap_or(0);
            seed[33] = u8::try_from(row).unwrap_or(0);
            *slot = rej_ntt_poly(&seed);
        }
    }
    matrix
}

/// Expands the private seed into the short secret vectors (algorithm 33).
#[must_use]
pub(crate) fn expand_s(rho_prime: &[u8; 64]) -> ([DsaPoly; L], [DsaPoly; K]) {
    let mut first = [DsaPoly::zero(); L];
    let mut second = [DsaPoly::zero(); K];
    for (index, slot) in first.iter_mut().enumerate() {
        *slot = rej_bounded_poly(&bounded_seed(rho_prime, index), ETA);
    }
    for (index, slot) in second.iter_mut().enumerate() {
        *slot = rej_bounded_poly(&bounded_seed(rho_prime, index + L), ETA);
    }
    (first, second)
}

/// Builds the 66-byte bounded-sampling seed for a vector index.
fn bounded_seed(rho_prime: &[u8; 64], index: usize) -> [u8; 66] {
    let mut seed = [0_u8; 66];
    seed[..64].copy_from_slice(rho_prime);
    let narrow = u16::try_from(index).unwrap_or(0);
    seed[64..].copy_from_slice(&narrow.to_le_bytes());
    seed
}

/// Samples the `l` mask polynomials for one loop counter (algorithm 34).
#[must_use]
pub(crate) fn expand_mask(rho_prime: &[u8; 64], counter: u16) -> [DsaPoly; L] {
    let mut masks = [DsaPoly::zero(); L];
    for (index, slot) in masks.iter_mut().enumerate() {
        let mut seed = [0_u8; 66];
        seed[..64].copy_from_slice(rho_prime);
        let narrow = counter.wrapping_add(u16::try_from(index).unwrap_or(0));
        seed[64..].copy_from_slice(&narrow.to_le_bytes());
        let mut bytes = [0_u8; 640];
        shake256_seed(&seed, &mut bytes);
        *slot = DsaPoly::from_coefficients(unpack_mask(&bytes));
    }
    masks
}

/// SHAKE256 one-shot helper for mask expansion.
fn shake256_seed(seed: &[u8; 66], out: &mut [u8; 640]) {
    let mut sponge = Shake256::new();
    sponge.absorb(seed);
    sponge.squeeze(out);
}

/// Reverses `BitPack(v, gamma1 - 1, gamma1)` on 20-bit coefficients.
fn unpack_mask(bytes: &[u8; 640]) -> [i32; 256] {
    let mut out = [0_i32; 256];
    for (index, slot) in out.iter_mut().enumerate() {
        let mut value = 0_i32;
        for bit in 0..20 {
            let position = index * 20 + bit;
            let byte = bytes[position / 8];
            let raw = (byte >> (position % 8)) & 1;
            value += i32::from(raw) * (1_i32 << bit);
        }
        *slot = GAMMA1 - value;
    }
    out
}

/// Samples the sparse challenge polynomial from a 48-byte hash (algorithm 29).
#[must_use]
pub(crate) fn sample_in_ball(seed: &[u8; 48]) -> DsaPoly {
    let mut sponge = Shake256::new();
    sponge.absorb(seed);
    let mut signs = [0_u8; 8];
    sponge.squeeze(&mut signs);
    let mut coefficients = [0_i32; 256];
    for index in 256 - TAU..256 {
        let mut byte = [0_u8; 1];
        sponge.squeeze(&mut byte);
        let mut chosen = usize::from(byte[0]);
        while chosen > index {
            sponge.squeeze(&mut byte);
            chosen = usize::from(byte[0]);
        }
        coefficients[index] = coefficients[chosen];
        let sign_bit = index + TAU - 256;
        let bit = (signs[sign_bit / 8] >> (sign_bit % 8)) & 1;
        coefficients[chosen] = if bit == 1 { -1 } else { 1 };
    }
    DsaPoly::from_coefficients(coefficients)
}

#[cfg(test)]
mod tests {
    use super::{DsaPoly, ETA, GAMMA1, L, NttDsaPoly, TAU, coeff_from_half_byte, coeff_from_three_bytes, expand_a, expand_mask, expand_s, rej_bounded_poly, rej_ntt_poly, sample_in_ball};

    #[test]
    fn coefficient_decoders_respect_rejection_rules() {
        assert_eq!(coeff_from_three_bytes(1, 0, 0), Some(1), "three bytes");
        assert_eq!(coeff_from_three_bytes(0, 0, 0x80), Some(0), "top bit masked");
        assert_eq!(coeff_from_three_bytes(0xff, 0xff, 0x7f), None, "out of field");
        assert_eq!(coeff_from_half_byte(9, 4), None, "eta four rejects nine");
        assert_eq!(coeff_from_half_byte(8, 4), Some(-4), "eta four maps eight");
        assert_eq!(coeff_from_half_byte(15, 2), None, "eta two rejects fifteen");
    }

    #[test]
    fn uniform_sampling_is_deterministic_and_in_range() {
        let seed = [7_u8; 34];
        let first = rej_ntt_poly(&seed);
        assert_eq!(first, rej_ntt_poly(&seed), "deterministic");
        assert!(first.as_array().iter().all(|value| (0..8_380_417).contains(value)), "field range");
        assert_ne!(first, NttDsaPoly::zero(), "not degenerate");
    }

    #[test]
    fn bounded_sampling_stays_inside_eta() {
        let seed = [11_u8; 66];
        let poly = rej_bounded_poly(&seed, ETA);
        let centered = |value: i32| i64::from(value).rem_euclid(8_380_417);
        assert!(poly.as_array().iter().all(|value| centered(*value) <= 4 || centered(*value) >= 8_380_413), "range");
        let (first, second) = expand_s(&[3_u8; 64]);
        assert_eq!(first.len(), L, "first vector length");
        assert_eq!(second.len(), 6, "second vector length");
        assert_eq!(first, expand_s(&[3_u8; 64]).0, "deterministic");
    }

    #[test]
    fn mask_coefficients_lie_in_signed_range() {
        let masks = expand_mask(&[5_u8; 64], 0);
        let centered = |value: i32| {
            let plain = i64::from(value).rem_euclid(8_380_417);
            if plain > 4_190_208 { plain - 8_380_417 } else { plain }
        };
        for poly in masks {
            for value in poly.as_array() {
                let signed = centered(*value);
                assert!(signed > -i64::from(GAMMA1) && signed <= i64::from(GAMMA1), "mask range {signed}");
            }
        }
    }

    #[test]
    fn challenge_has_exact_hamming_weight() {
        let poly = sample_in_ball(&[9_u8; 48]);
        let nonzero = poly.as_array().iter().filter(|value| **value != 0).count();
        assert_eq!(nonzero, TAU, "hamming weight");
        assert_eq!(poly, sample_in_ball(&[9_u8; 48]), "deterministic");
    }

    #[test]
    fn matrix_is_square_and_deterministic() {
        let matrix = expand_a(&[13_u8; 32]);
        assert_eq!(matrix.len(), 6, "rows");
        assert_eq!(matrix[0].len(), L, "columns");
        assert_eq!(matrix[0][0], expand_a(&[13_u8; 32])[0][0], "deterministic");
        let _ = DsaPoly::zero();
    }
}
