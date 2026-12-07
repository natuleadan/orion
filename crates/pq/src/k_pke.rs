//! K-PKE core shared by all ML-KEM levels (FIPS 203, section 7).
//!
//! Message-level encryption over [`crate::poly`] vectors: matrix
//! expansion, CPA encryption and decryption. Buffers use the maximum
//! ML-KEM-1024 shape; each level uses only its own prefix, so the public
//! 768 path stays allocation-free while the other levels reuse the same
//! arithmetic.

use crate::kem::MlKemParams;
use crate::poly::{NttPoly, Poly};
use crate::sample::{prf_eta2, prf_eta3, sample_cbd_eta2, sample_cbd_eta3, sample_ntt};

/// Bytes per 12-bit polynomial.
pub(crate) const T_BYTES: usize = 384;
/// Largest supported rank (`k` of ML-KEM-1024).
pub(crate) const MAX_K: usize = 4;
/// Largest encapsulation key (ML-KEM-1024).
pub(crate) const MAX_EK: usize = 1568;
/// Largest decapsulation key (ML-KEM-1024).
pub(crate) const MAX_DK: usize = 3168;
/// Largest ciphertext (ML-KEM-1024).
pub(crate) const MAX_CT: usize = 1568;

/// Samples the public matrix (`A[i][j]` from `XOF(rho, j, i)`).
pub(crate) fn sample_matrix<P: MlKemParams>(rho: &[u8; 32]) -> [[NttPoly; MAX_K]; MAX_K] {
    let mut matrix = [[NttPoly::from_coefficients([0_i16; 256]); MAX_K]; MAX_K];
    for (row, matrix_row) in matrix.iter_mut().enumerate().take(P::K) {
        for (col, slot) in matrix_row.iter_mut().enumerate().take(P::K) {
            let col_byte = u8::try_from(col).unwrap_or(0);
            let row_byte = u8::try_from(row).unwrap_or(0);
            *slot = sample_ntt(rho, col_byte, row_byte);
        }
    }
    matrix
}

/// Samples the transposed matrix (`A^T[i][j]` from `XOF(rho, i, j)`).
pub(crate) fn transposed<P: MlKemParams>(rho: &[u8; 32]) -> [[NttPoly; MAX_K]; MAX_K] {
    let mut matrix = [[NttPoly::from_coefficients([0_i16; 256]); MAX_K]; MAX_K];
    for (row, matrix_row) in matrix.iter_mut().enumerate().take(P::K) {
        for (col, slot) in matrix_row.iter_mut().enumerate().take(P::K) {
            let col_byte = u8::try_from(col).unwrap_or(0);
            let row_byte = u8::try_from(row).unwrap_or(0);
            *slot = sample_ntt(rho, row_byte, col_byte);
        }
    }
    matrix
}

/// Samples one centered-binomial polynomial for the requested `eta`.
fn sample_bounded(sigma: &[u8; 32], nonce: u8, eta: usize) -> Poly {
    match eta {
        2 => sample_cbd_eta2(&prf_eta2(sigma, nonce)),
        3 => sample_cbd_eta3(&prf_eta3(sigma, nonce)),
        _ => Poly::zero(),
    }
}

/// Samples a secret and error vector with independent widths from `nonce`.
///
/// Key generation passes `eta1` twice per FIPS 203 algorithm 6; encryption
/// passes `eta1` then `eta2` per algorithm 8.
pub(crate) fn sample_keys<P: MlKemParams>(
    sigma: &[u8; 32],
    nonce: u8,
    eta1: usize,
    eta2: usize,
) -> ([Poly; MAX_K], [Poly; MAX_K]) {
    let mut secret = [Poly::zero(); MAX_K];
    let mut error = [Poly::zero(); MAX_K];
    for (index, slot) in secret.iter_mut().enumerate().take(P::K) {
        let at = nonce.wrapping_add(u8::try_from(index).unwrap_or(0));
        *slot = sample_bounded(sigma, at, eta1);
    }
    let rank_byte = u8::try_from(P::K).unwrap_or(0);
    for (index, slot) in error.iter_mut().enumerate().take(P::K) {
        let at = nonce.wrapping_add(rank_byte).wrapping_add(u8::try_from(index).unwrap_or(0));
        *slot = sample_bounded(sigma, at, eta2);
    }
    (secret, error)
}

/// Transforms the first `count` polynomials of a vector.
pub(crate) fn transform_all(vector: &[Poly; MAX_K], count: usize) -> [NttPoly; MAX_K] {
    let mut out = [NttPoly::from_coefficients([0_i16; 256]); MAX_K];
    for (index, slot) in out.iter_mut().enumerate().take(count) {
        *slot = vector[index].ntt();
    }
    out
}

/// Decodes `count` 12-bit vectors from the encapsulation prefix.
pub(crate) fn decode_vector(bytes: &[u8], count: usize) -> [NttPoly; MAX_K] {
    let mut out = [NttPoly::from_coefficients([0_i16; 256]); MAX_K];
    for (index, slot) in out.iter_mut().enumerate().take(count) {
        let mut chunk = [0_u8; T_BYTES];
        chunk.copy_from_slice(&bytes[index * T_BYTES..index * T_BYTES + T_BYTES]);
        *slot = NttPoly::from_coefficients(crate::compress::byte_decode(&chunk, 12));
    }
    out
}

/// Decodes the public vector from an encapsulation key.
pub(crate) fn decode_public<P: MlKemParams>(encapsulation: &[u8]) -> [NttPoly; MAX_K] {
    decode_vector(&encapsulation[..P::PUBLIC_PREFIX], P::K)
}

/// Extracts `rho` from an encapsulation key.
pub(crate) fn rho_of<P: MlKemParams>(encapsulation: &[u8]) -> [u8; 32] {
    let mut rho = [0_u8; 32];
    rho.copy_from_slice(&encapsulation[P::PUBLIC_PREFIX..P::PUBLIC_PREFIX + 32]);
    rho
}

/// K-PKE key generation: expands the matrix, samples secrets and
/// returns `(t_hat, s_hat)` with `t_hat = A s_hat + e_hat`.
pub(crate) fn keygen<P: MlKemParams>(rho: &[u8; 32], sigma: &[u8; 32]) -> ([NttPoly; MAX_K], [NttPoly; MAX_K]) {
    let matrix = sample_matrix::<P>(rho);
    let (secret, error) = sample_keys::<P>(sigma, 0, P::ETA1, P::ETA1);
    let secret_hat = transform_all(&secret, P::K);
    let error_hat = transform_all(&error, P::K);
    let mut public_hat = [NttPoly::from_coefficients([0_i16; 256]); MAX_K];
    for (matrix_row, public_slot) in matrix.iter().zip(public_hat.iter_mut()).take(P::K) {
        let mut acc = NttPoly::from_coefficients([0_i16; 256]);
        for (entry, secret_poly) in matrix_row.iter().zip(secret_hat.iter()).take(P::K) {
            acc = acc.add(&entry.basemul(secret_poly));
        }
        *public_slot = acc;
    }
    for (public_slot, error_poly) in public_hat.iter_mut().zip(error_hat.iter()).take(P::K) {
        *public_slot = public_slot.add(error_poly);
    }
    (public_hat, secret_hat)
}

/// K-PKE encryption core shared by encapsulation and the rejection check.
pub(crate) fn encrypt_inner<P: MlKemParams>(
    matrix_t: &[[NttPoly; MAX_K]; MAX_K],
    public_hat: &[NttPoly; MAX_K],
    message: &[u8; 32],
    coins: &[u8; 32],
) -> ([u8; MAX_CT], [u8; 32]) {
    let rank_byte = u8::try_from(P::K).unwrap_or(0);
    let (random, error1) = sample_keys::<P>(coins, 0, P::ETA1, P::ETA2);
    let error2 = sample_bounded(coins, 2 * rank_byte, P::ETA2);
    let random_hat = transform_all(&random, P::K);
    let error1_hat = transform_all(&error1, P::K);
    let mut poly_u = [Poly::zero(); MAX_K];
    for (row, slot) in poly_u.iter_mut().enumerate().take(P::K) {
        let mut acc = NttPoly::from_coefficients([0_i16; 256]);
        for (col, entry) in matrix_t[row].iter().enumerate().take(P::K) {
            acc = acc.add(&entry.basemul(&random_hat[col]));
        }
        *slot = acc.inv_ntt().add(&error1_hat[row].inv_ntt());
    }
    let mut mask = NttPoly::from_coefficients([0_i16; 256]);
    for (col, entry) in public_hat.iter().enumerate().take(P::K) {
        mask = mask.add(&entry.basemul(&random_hat[col]));
    }
    let message_poly = Poly::from_coefficients(decode_bits(message));
    let poly_v = mask.inv_ntt().add(&error2).add(&message_poly);
    let mut ciphertext = [0_u8; MAX_CT];
    for (row, poly) in poly_u.iter().enumerate().take(P::K) {
        let mut compressed = [0_i16; 256];
        for (index, coeff) in poly.as_array().iter().enumerate() {
            compressed[index] = i16::try_from(crate::compress::compress(*coeff, P::DU)).unwrap_or(0);
        }
        let packed = crate::compress::byte_encode(&compressed, P::DU);
        ciphertext[row * P::U_BYTES..(row + 1) * P::U_BYTES].copy_from_slice(packed.as_slice());
    }
    let mut compressed = [0_i16; 256];
    for (index, coeff) in poly_v.as_array().iter().enumerate() {
        compressed[index] = i16::try_from(crate::compress::compress(*coeff, P::DV)).unwrap_or(0);
    }
    let packed = crate::compress::byte_encode(&compressed, P::DV);
    ciphertext[P::CT_V_OFFSET..P::CT_V_OFFSET + P::V_BYTES].copy_from_slice(packed.as_slice());
    (ciphertext, *message)
}

/// K-PKE decryption core: recovers the 32-byte message.
pub(crate) fn decrypt_inner<P: MlKemParams>(secret_hat: &[NttPoly; MAX_K], ciphertext: &[u8]) -> [u8; 32] {
    let mut poly_u = [Poly::zero(); MAX_K];
    for (row, slot) in poly_u.iter_mut().enumerate().take(P::K) {
        let mut chunk = [0_u8; 352];
        chunk[..P::U_BYTES].copy_from_slice(&ciphertext[row * P::U_BYTES..(row + 1) * P::U_BYTES]);
        let coeffs = crate::compress::byte_decode(&chunk[..P::U_BYTES], P::DU);
        let mut plain = [0_i16; 256];
        for (index, coeff) in coeffs.iter().enumerate() {
            plain[index] = crate::compress::decompress(u16::try_from(*coeff).unwrap_or(0), P::DU);
        }
        *slot = Poly::from_coefficients(plain);
    }
    let mut chunk = [0_u8; 160];
    chunk[..P::V_BYTES].copy_from_slice(&ciphertext[P::CT_V_OFFSET..P::CT_V_OFFSET + P::V_BYTES]);
    let coeffs = crate::compress::byte_decode(&chunk[..P::V_BYTES], P::DV);
    let mut plain_v = [0_i16; 256];
    for (index, coeff) in coeffs.iter().enumerate() {
        plain_v[index] = crate::compress::decompress(u16::try_from(*coeff).unwrap_or(0), P::DV);
    }
    let poly_v = Poly::from_coefficients(plain_v);
    let poly_u_hat = transform_all(&poly_u, P::K);
    let mut mask = NttPoly::from_coefficients([0_i16; 256]);
    for (col, entry) in secret_hat.iter().enumerate().take(P::K) {
        mask = mask.add(&entry.basemul(&poly_u_hat[col]));
    }
    let recovered = poly_v.sub(&mask.inv_ntt());
    let mut message = [0_u8; 32];
    for (index, coeff) in recovered.as_array().iter().enumerate() {
        let bit = crate::compress::compress(*coeff, 1);
        message[index / 8] |= u8::try_from(bit << (index % 8)).unwrap_or(0);
    }
    message
}

/// Lifts message bits into a polynomial (`Decompress_1` per bit).
fn decode_bits(message: &[u8; 32]) -> [i16; 256] {
    let mut out = [0_i16; 256];
    for (index, slot) in out.iter_mut().enumerate() {
        let bit = (message[index / 8] >> (index % 8)) & 1;
        *slot = crate::compress::decompress(u16::from(bit), 1);
    }
    out
}
