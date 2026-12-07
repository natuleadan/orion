//! Parameterized encodings and sampling shared by ML-DSA-44 and ML-DSA-87.
//!
//! ML-DSA-65 keeps its specialized zero-allocation path. The extra levels
//! reuse the same field and NTT but need runtime widths, so buffers use the
//! largest supported shape and each level consumes only its own prefix.

use crate::dsa_ntt::Q;
use crate::dsa_poly::{DsaPoly, NttDsaPoly};
use crate::shake::{Shake128, Shake256};

/// Largest matrix rank across the three parameter sets.
pub(crate) const MAX_K: usize = 8;
/// Largest vector dimension across the three parameter sets.
pub(crate) const MAX_L: usize = 7;
/// Largest verification key.
pub(crate) const MAX_PK: usize = 2592;
/// Largest signing key buffer (ML-DSA-87 needs 4896 bytes).
pub(crate) const MAX_SK: usize = 5376;
/// Largest signature buffer (ML-DSA-87 needs 4627 bytes).
pub(crate) const MAX_SIG: usize = 4628;
/// Largest compressed challenge (ML-DSA-87 uses 64 bytes).
pub(crate) const MAX_CHALLENGE: usize = 64;
/// Largest hint encoding (`omega + k` of ML-DSA-44 is 84).
pub(crate) const MAX_HINT: usize = 88;

/// Number of bits needed to represent every value in `[0, bound]`.
pub(crate) const fn bitlen(bound: i32) -> u32 {
    let mut bits = 0_u32;
    let mut value = bound;
    while value > 0 {
        bits += 1;
        value >>= 1;
    }
    bits
}

/// Samples one NTT coefficient from three bytes (FIPS 204 algorithm 14).
fn coeff_from_three(first: u8, second: u8, third: u8) -> Option<i32> {
    let value = i32::from(first) + 256 * i32::from(second) + 65_536 * i32::from(third & 0x7f);
    (value < Q).then_some(value)
}

/// Samples one short coefficient from a half byte (FIPS 204 algorithm 15).
fn coeff_from_half(byte: u8, eta: i32) -> Option<i32> {
    if eta == 4 && byte < 9 {
        Some(4 - i32::from(byte))
    } else if eta == 2 && byte < 15 {
        Some(2 - i32::from(byte % 5))
    } else {
        None
    }
}

/// Rejection-samples an NTT-domain polynomial from a 34-byte seed.
pub(crate) fn rej_ntt(seed: &[u8; 34]) -> NttDsaPoly {
    let mut sponge = Shake128::new();
    sponge.absorb(seed);
    let mut coefficients = [0_i32; 256];
    let mut written = 0;
    while written < 256 {
        let mut bytes = [0_u8; 3];
        sponge.squeeze(&mut bytes);
        if let Some(value) = coeff_from_three(bytes[0], bytes[1], bytes[2]) {
            coefficients[written] = value;
            written += 1;
        }
    }
    NttDsaPoly::from_coefficients(coefficients)
}

/// Rejection-samples a short polynomial from a 66-byte seed.
pub(crate) fn rej_bounded(seed: &[u8; 66], eta: i32) -> DsaPoly {
    let mut sponge = Shake256::new();
    sponge.absorb(seed);
    let mut coefficients = [0_i32; 256];
    let mut written = 0;
    while written < 256 {
        let mut byte = [0_u8; 1];
        sponge.squeeze(&mut byte);
        for half in [byte[0] & 0x0f, byte[0] >> 4] {
            if written < 256 {
                if let Some(value) = coeff_from_half(half, eta) {
                    coefficients[written] = value;
                    written += 1;
                }
            }
        }
    }
    DsaPoly::from_coefficients(coefficients)
}

/// Builds a bounded-sampling seed `rho' || le16(index)`.
pub(crate) fn bounded_seed(rho_prime: &[u8; 64], index: usize) -> [u8; 66] {
    let mut seed = [0_u8; 66];
    seed[..64].copy_from_slice(rho_prime);
    let narrow = u16::try_from(index).unwrap_or(0);
    seed[64..].copy_from_slice(&narrow.to_le_bytes());
    seed
}

/// Samples the `k x l` NTT matrix from `rho`.
#[expect(clippy::large_stack_arrays, reason = "fixed maximum matrix shape for extra levels")]
pub(crate) fn expand_a(rho: &[u8; 32], k: usize, l: usize) -> [[NttDsaPoly; MAX_L]; MAX_K] {
    let mut matrix = [[NttDsaPoly::zero(); MAX_L]; MAX_K];
    for (row, matrix_row) in matrix.iter_mut().enumerate().take(k) {
        for (column, slot) in matrix_row.iter_mut().enumerate().take(l) {
            let mut seed = [0_u8; 34];
            seed[..32].copy_from_slice(rho);
            seed[32] = u8::try_from(column).unwrap_or(0);
            seed[33] = u8::try_from(row).unwrap_or(0);
            *slot = rej_ntt(&seed);
        }
    }
    matrix
}

/// Samples the two short secret vectors.
pub(crate) fn expand_s(
    rho_prime: &[u8; 64],
    k: usize,
    l: usize,
    eta: i32,
) -> ([DsaPoly; MAX_L], [DsaPoly; MAX_K]) {
    let mut first = [DsaPoly::zero(); MAX_L];
    let mut second = [DsaPoly::zero(); MAX_K];
    for (index, slot) in first.iter_mut().enumerate().take(l) {
        *slot = rej_bounded(&bounded_seed(rho_prime, index), eta);
    }
    for (index, slot) in second.iter_mut().enumerate().take(k) {
        *slot = rej_bounded(&bounded_seed(rho_prime, index + l), eta);
    }
    (first, second)
}

/// Samples the masking vector for one loop counter.
pub(crate) fn expand_mask(
    rho_prime: &[u8; 64],
    counter: u16,
    l: usize,
    bits: u32,
    gamma1: i32,
) -> [DsaPoly; MAX_L] {
    let mut masks = [DsaPoly::zero(); MAX_L];
    let bytes_len = 32 * usize::try_from(bits).unwrap_or(0);
    let mut bytes = [0_u8; 640];
    for (index, slot) in masks.iter_mut().enumerate().take(l) {
        let mut seed = bounded_seed(rho_prime, index);
        seed[64..].copy_from_slice(&counter.wrapping_add(u16::try_from(index).unwrap_or(0)).to_le_bytes());
        let mut sponge = Shake256::new();
        sponge.absorb(&seed);
        sponge.squeeze(&mut bytes[..bytes_len]);
        let mut coefficients = [0_i32; 256];
        for (position, coefficient) in coefficients.iter_mut().enumerate() {
            let mut value = 0_i32;
            for bit in 0..bits {
                let at = position * usize::try_from(bits).unwrap_or(0) + usize::try_from(bit).unwrap_or(0);
                value += i32::from((bytes[at / 8] >> (at % 8)) & 1) * (1_i32 << bit);
            }
            *coefficient = gamma1 - value;
        }
        *slot = DsaPoly::from_coefficients(coefficients);
    }
    bytes.fill(0);
    masks
}

/// Samples the sparse challenge from a 32/48/64-byte hash.
pub(crate) fn sample_in_ball(seed: &[u8], tau: usize) -> DsaPoly {
    let mut sponge = Shake256::new();
    sponge.absorb(seed);
    let mut signs = [0_u8; 8];
    sponge.squeeze(&mut signs);
    let mut coefficients = [0_i32; 256];
    for index in 256 - tau..256 {
        let mut byte = [0_u8; 1];
        sponge.squeeze(&mut byte);
        let mut chosen = usize::from(byte[0]);
        while chosen > index {
            sponge.squeeze(&mut byte);
            chosen = usize::from(byte[0]);
        }
        coefficients[index] = coefficients[chosen];
        let bit_index = index + tau - 256;
        let bit = (signs[bit_index / 8] >> (bit_index % 8)) & 1;
        coefficients[chosen] = if bit == 1 { -1 } else { 1 };
    }
    DsaPoly::from_coefficients(coefficients)
}

/// Centered representative of `value` modulo `modulus`.
fn centered(value: i32, modulus: i32) -> i32 {
    let reduced = value.rem_euclid(modulus);
    if reduced > modulus / 2 {
        reduced - modulus
    } else {
        reduced
    }
}

/// Decomposes `value = high * alpha + low` with the top-class fold.
pub(crate) fn decompose(value: i32, alpha: i32, _classes: i32) -> (i32, i32) {
    let plus = value.rem_euclid(Q);
    let low = centered(plus, alpha);
    if plus - low == Q - 1 {
        (0, low - 1)
    } else {
        ((plus - low) / alpha, low)
    }
}

/// High part of the parameterized decomposition.
pub(crate) fn high_bits(value: i32, alpha: i32, classes: i32) -> i32 {
    decompose(value, alpha, classes).0
}

/// Low part of the parameterized decomposition.
pub(crate) fn low_bits(value: i32, alpha: i32, classes: i32) -> i32 {
    decompose(value, alpha, classes).1
}

/// Hint bit for an offset applied to a coefficient.
pub(crate) fn make_hint(offset: i32, value: i32, alpha: i32, classes: i32) -> bool {
    high_bits(value, alpha, classes) != high_bits(value + offset, alpha, classes)
}

/// Reconstruction of high bits from a hint bit.
pub(crate) fn use_hint(hint: u8, value: i32, alpha: i32, classes: i32) -> i32 {
    let (high, low) = decompose(value, alpha, classes);
    if hint == 0 {
        return high;
    }
    if low > 0 {
        (high + 1) % classes
    } else {
        (high + classes - 1) % classes
    }
}

/// Packs coefficient codes into a byte buffer, least-significant bit first.
pub(crate) fn pack(codes: &[i32; 256], bits: u32, out: &mut [u8]) {
    for (index, code) in codes.iter().enumerate() {
        for bit in 0..bits {
            if (code >> bit) & 1 == 1 {
                let at = index * usize::try_from(bits).unwrap_or(0) + usize::try_from(bit).unwrap_or(0);
                out[at / 8] |= 1 << (at % 8);
            }
        }
    }
}

/// Unpacks coefficient codes from a byte buffer.
pub(crate) fn unpack(bytes: &[u8], bits: u32) -> [i32; 256] {
    let mut out = [0_i32; 256];
    for (index, slot) in out.iter_mut().enumerate() {
        let mut code = 0_i32;
        for bit in 0..bits {
            let at = index * usize::try_from(bits).unwrap_or(0) + usize::try_from(bit).unwrap_or(0);
            code += i32::from((bytes[at / 8] >> (at % 8)) & 1) * (1_i32 << bit);
        }
        *slot = code;
    }
    out
}

/// `SimpleBitPack` for the high bits of `t`.
pub(crate) fn pack_high(values: &[i32; 256], out: &mut [u8]) {
    pack(values, 10, out);
}

/// `SimpleBitUnpack` for the high bits of `t`.
pub(crate) fn unpack_high(bytes: &[u8]) -> [i32; 256] {
    unpack(bytes, 10)
}

/// `BitPack(w, eta, eta)` for short secrets.
pub(crate) fn pack_short(values: &[i32; 256], eta: i32, out: &mut [u8]) {
    let bias = eta;
    let mut codes = [0_i32; 256];
    for (slot, value) in codes.iter_mut().zip(values) {
        let signed = if *value > Q / 2 { *value - Q } else { *value };
        *slot = bias - signed;
    }
    pack(&codes, bitlen(2 * eta), out);
}

/// `BitUnpack(v, eta, eta)` for short secrets.
pub(crate) fn unpack_short(bytes: &[u8], eta: i32) -> [i32; 256] {
    let codes = unpack(bytes, bitlen(2 * eta));
    let mut out = codes;
    for slot in &mut out {
        *slot = eta - *slot;
    }
    out
}

/// `BitPack(w, 2^12 - 1, 2^12)` for the low bits of `t`.
pub(crate) fn pack_low(values: &[i32; 256], out: &mut [u8]) {
    let mut codes = [0_i32; 256];
    for (slot, value) in codes.iter_mut().zip(values) {
        let signed = if *value > Q / 2 { *value - Q } else { *value };
        *slot = 4096 - signed;
    }
    pack(&codes, 13, out);
}

/// `BitUnpack(v, 2^12 - 1, 2^12)` for the low bits of `t`.
pub(crate) fn unpack_low(bytes: &[u8]) -> [i32; 256] {
    let mut out = unpack(bytes, 13);
    for slot in &mut out {
        *slot = 4096 - *slot;
    }
    out
}

/// `BitPack(w, gamma1 - 1, gamma1)` for the signature response.
pub(crate) fn pack_response(values: &[i32; 256], gamma1: i32, bits: u32, out: &mut [u8]) {
    let mut codes = [0_i32; 256];
    for (slot, value) in codes.iter_mut().zip(values) {
        let signed = if *value > Q / 2 { *value - Q } else { *value };
        *slot = gamma1 - signed;
    }
    pack(&codes, bits, out);
}

/// `BitUnpack(v, gamma1 - 1, gamma1)` for the signature response.
pub(crate) fn unpack_response(bytes: &[u8], gamma1: i32, bits: u32) -> [i32; 256] {
    let mut out = unpack(bytes, bits);
    for slot in &mut out {
        *slot = gamma1 - *slot;
    }
    out
}

/// Sparse hint encoding (algorithm 20).
pub(crate) fn hint_pack(hint: &[[u8; 256]; MAX_K], k: usize, omega: usize, out: &mut [u8]) {
    let mut written = 0_usize;
    for (index, poly) in hint.iter().enumerate().take(k) {
        for (position, flag) in poly.iter().enumerate() {
            if *flag != 0 {
                out[written] = u8::try_from(position).unwrap_or(255);
                written += 1;
            }
        }
        out[omega + index] = u8::try_from(written).unwrap_or(255);
    }
}

/// Sparse hint decoding with malformed-input rejection (algorithm 21).
pub(crate) fn hint_unpack(bytes: &[u8], k: usize, omega: usize) -> Option<[[u8; 256]; MAX_K]> {
    let mut hint = [[0_u8; 256]; MAX_K];
    let mut read = 0_usize;
    for index in 0..k {
        let end = usize::from(bytes[omega + index]);
        if end < read || end > omega {
            return None;
        }
        let first = read;
        while read < end {
            if read > first && bytes[read - 1] >= bytes[read] {
                return None;
            }
            hint[index][usize::from(bytes[read])] = 1;
            read += 1;
        }
    }
    if bytes[read..omega].iter().any(|byte| *byte != 0) {
        return None;
    }
    Some(hint)
}
