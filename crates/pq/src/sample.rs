//! CBD and NTT sampling for ML-KEM (FIPS 203, Algorithms 4, 5, 7).
//!
//! [`prf_eta2`] and [`prf_eta3`] expand a seed with a nonce into the
//! fixed-size buffers the binomial sampler consumes. `sample_cbd`
//! maps those buffers to small polynomials without any secret index or
//! branch, and [`sample_ntt`] rejection-samples a uniform NTT-domain
//! polynomial from `SHAKE128(rho || col || row)`.
//!
//! # Examples
//!
//! ```
//! use orion_pq::sample::{prf_eta2, sample_cbd_eta2};
//!
//! let bytes = prf_eta2(&[0x42; 32], 7);
//! let poly = sample_cbd_eta2(&bytes);
//! assert_eq!(poly.as_array().len(), 256, "degree");
//! ```

use crate::ntt::{Q, canonicalize};
use crate::poly::NttPoly;
use crate::poly::Poly;
use crate::shake::{Shake128, Shake256};

/// Expands `sigma` with `nonce` into 128 pseudorandom bytes (`eta = 2`).
#[must_use]
pub fn prf_eta2(sigma: &[u8; 32], nonce: u8) -> [u8; 128] {
    let mut xof = Shake256::new();
    xof.absorb(sigma);
    xof.absorb(&[nonce]);
    let mut out = [0_u8; 128];
    xof.squeeze(&mut out);
    out
}

/// Expands `sigma` with `nonce` into 192 pseudorandom bytes (`eta = 3`).
#[must_use]
pub fn prf_eta3(sigma: &[u8; 32], nonce: u8) -> [u8; 192] {
    let mut xof = Shake256::new();
    xof.absorb(sigma);
    xof.absorb(&[nonce]);
    let mut out = [0_u8; 192];
    xof.squeeze(&mut out);
    out
}

/// Reads one bit (`LSB`-first) from `bytes`.
fn bit_at(bytes: &[u8], index: usize) -> u8 {
    (bytes[index / 8] >> (index % 8)) & 1
}

/// Samples a centered-binomial polynomial with the given half-width.
///
/// Coefficient `i` is the difference of two `half_width`-bit sums drawn
/// from consecutive bits, mapped into `[0, q)`.
fn sample_cbd(bytes: &[u8], half_width: usize, per_coeff: usize) -> Poly {
    let mut coeffs = [0_i16; 256];
    for (index, slot) in coeffs.iter_mut().enumerate() {
        let base = index * per_coeff;
        let mut heads = 0_u8;
        let mut tails = 0_u8;
        for bit in 0..half_width {
            heads += bit_at(bytes, base + bit);
            tails += bit_at(bytes, base + half_width + bit);
        }
        *slot = canonicalize(i16::from(heads) - i16::from(tails));
    }
    Poly::from_coefficients(coeffs)
}

/// Samples a binomial polynomial with `eta = 2` from 128 bytes.
#[must_use]
pub fn sample_cbd_eta2(bytes: &[u8; 128]) -> Poly {
    sample_cbd(bytes, 2, 4)
}

/// Samples a binomial polynomial with `eta = 3` from 192 bytes.
#[must_use]
pub fn sample_cbd_eta3(bytes: &[u8; 192]) -> Poly {
    sample_cbd(bytes, 3, 6)
}

/// Rejection-samples a uniform NTT polynomial from `SHAKE128(rho || col || row)`.
///
/// Column comes first per the matrix convention; the stream is public,
/// so fetching more blocks on rejection leaks nothing.
///
/// # Examples
///
/// ```
/// use orion_pq::sample::sample_ntt;
///
/// let first = sample_ntt(&[0x11; 32], 0, 0);
/// let second = sample_ntt(&[0x11; 32], 0, 0);
/// assert_eq!(first, second, "deterministic");
/// ```
pub fn sample_ntt(rho: &[u8; 32], col: u8, row: u8) -> NttPoly {
    let mut xof = Shake128::new();
    xof.absorb(rho);
    xof.absorb(&[col, row]);
    let modulus = u16::try_from(Q).unwrap_or(0);
    let mut coeffs = [0_i16; 256];
    let mut filled = 0;
    while filled < 256 {
        let mut block = [0_u8; 168];
        xof.squeeze(&mut block);
        let mut chunk = 0;
        while chunk < 56 && filled < 256 {
            let low = block[3 * chunk];
            let mid = block[3 * chunk + 1];
            let high = block[3 * chunk + 2];
            let first = u16::from(low) | ((u16::from(mid) & 15) << 8);
            if first < modulus {
                coeffs[filled] = i16::try_from(first).unwrap_or(0);
                filled += 1;
                if filled == 256 {
                    break;
                }
            }
            let second = (u16::from(mid) >> 4) | (u16::from(high) << 4);
            if second < modulus && filled < 256 {
                coeffs[filled] = i16::try_from(second).unwrap_or(0);
                filled += 1;
            }
            chunk += 1;
        }
    }
    NttPoly::from_coefficients(coeffs)
}

#[cfg(test)]
mod tests {
    use super::{prf_eta2, prf_eta3, sample_cbd_eta2, sample_cbd_eta3, sample_ntt};

    fn decode_hex_128(text: &str) -> [u8; 128] {
        let mut out = [0_u8; 128];
        for (index, slot) in out.iter_mut().enumerate() {
            *slot = u8::from_str_radix(&text[2 * index..2 * index + 2], 16).expect("hex");
        }
        out
    }

    fn decode_hex_192(text: &str) -> [u8; 192] {
        let mut out = [0_u8; 192];
        for (index, slot) in out.iter_mut().enumerate() {
            *slot = u8::from_str_radix(&text[2 * index..2 * index + 2], 16).expect("hex");
        }
        out
    }

    fn decode_hex_32(text: &str) -> [u8; 32] {
        let mut out = [0_u8; 32];
        for (index, slot) in out.iter_mut().enumerate() {
            *slot = u8::from_str_radix(&text[2 * index..2 * index + 2], 16).expect("hex");
        }
        out
    }

    #[test]
    fn cbd_matches_hand_computation() {
        let mut narrow = [0_u8; 128];
        narrow[0] = 0x07;
        let poly = sample_cbd_eta2(&narrow);
        assert_eq!(poly.as_array()[0], 1, "two heads minus one tail");
        assert_eq!(poly.as_array()[1], 0, "zero nibble");
        let mut wide = [0_u8; 192];
        wide[0] = 0x07;
        let poly = sample_cbd_eta3(&wide);
        assert_eq!(poly.as_array()[0], 3, "three heads");
    }

    #[test]
    fn cbd_stays_within_eta() {
        let bytes = prf_eta2(&[0x42; 32], 7);
        let poly = sample_cbd_eta2(&bytes);
        for coeff in poly.as_array() {
            let in_range = *coeff <= 2 || *coeff >= super::Q - 2;
            assert!(in_range, "eta2 range for {coeff}");
        }
        let bytes = prf_eta3(&[0x99; 32], 11);
        let poly = sample_cbd_eta3(&bytes);
        for coeff in poly.as_array() {
            let in_range = *coeff <= 3 || *coeff >= super::Q - 3;
            assert!(in_range, "eta3 range for {coeff}");
        }
    }

    #[test]
    fn prf_matches_oracle_layout() {
        let out = prf_eta2(&[0x42; 32], 7);
        let expected = decode_hex_128("bfd2e9cab23590b5ec4f621b353ba0c0d56d065901fc89d06abe4e521a781e1ed08a9fc123d0ffc2a5072fcb563f2d6ba5e6578e45229d84f40528576afaf6050fea7045b1aebd2118d51e0d233c9ab486d744f3f5f84813c32c7d291b1b31d9ce046dbf2cc5095a0753d69a7399bb032c531dbd3c80d2044ddefa1c0a2a93d8");
        assert_eq!(out, expected, "eta2 bytes");
        let out = prf_eta3(&[0x99; 32], 11);
        let expected = decode_hex_192("ff34dad30934515ac4d08c5c10ccb9ab26af74379e3c803924129d027a50b5156558c148b3a0280623294ebdb2d9b4832cbc834c79f6d4bdfb354096c59e1d21061f59862dfb683546e1db94a9f1ea018bfe376cb94507dd4585926ec5688a407f1f749eeb39fc28c5b0459d4334a1daf4f7ecd6d83cb641373039b50b44bb2cc1be54b7a9c0c2d866869c5a395aa5e9bafa8e2942755a99c405064ea6191d20abde81860e2b90203c923b0599cbe5a70c4da8d14af744c8807ee263a40e2a1b");
        assert_eq!(out, expected, "eta3 bytes");
    }

    #[test]
    fn xof_matches_oracle_layout() {
        use crate::shake::Shake128;

        let mut xof = Shake128::new();
        xof.absorb(&[0x11; 32]);
        xof.absorb(&[3, 5]);
        let mut first = [0_u8; 32];
        xof.squeeze(&mut first);
        assert_eq!(
            first,
            decode_hex_32("ead000acd07e31c49d5214c90d990a9966cf6ca56e7654b67d5b3dc1f874b09d"),
            "rho || col || row"
        );
        let poly = sample_ntt(&[0x11; 32], 3, 5);
        assert!((0..super::Q).contains(&poly.as_array()[0]), "canonical");
        let other = sample_ntt(&[0x11; 32], 5, 3);
        assert_ne!(poly, other, "order matters");
        assert_eq!(poly, sample_ntt(&[0x11; 32], 3, 5), "deterministic");
    }
}
