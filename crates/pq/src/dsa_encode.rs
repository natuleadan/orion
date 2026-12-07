//! Byte encodings for ML-DSA-65 keys, signatures and commitments.
//!
//! Bit order is little-endian within each coefficient and within each byte,
//! matching FIPS 204 algorithms 9–28. All buffers are fixed size so the
//! crate stays allocation-free; malformed untrusted encodings return `None`.

use crate::dsa_ntt::Q;
use crate::dsa_poly::DsaPoly;
use crate::dsa_sample::{K, L};

/// Compressed public-key length for ML-DSA-65.
pub(crate) const PK_LEN: usize = 32 + 32 * K * 10;
/// Signing-key length for ML-DSA-65.
pub(crate) const SK_LEN: usize = 32 + 32 + 64 + 32 * ((L + K) * 4 + K * 13);
/// Signature length for ML-DSA-65.
pub(crate) const SIG_LEN: usize = 48 + L * 32 * 20 + 55 + K;
/// Hint byte length for ML-DSA-65 (`omega + k`).
pub(crate) const HINT_LEN: usize = 55 + K;

/// Decoded signing-key components in FIPS 204 order.
pub(crate) type DecodedSecretKey = (
    [u8; 32],
    [u8; 32],
    [u8; 64],
    [DsaPoly; L],
    [DsaPoly; K],
    [DsaPoly; K],
);

/// Decoded signature components in FIPS 204 order.
pub(crate) type DecodedSignature = ([u8; 48], [DsaPoly; L], [[u8; 256]; K]);

/// Packs pre-biased coefficient codes into a fixed byte buffer.
fn pack_codes<const BITS: usize, const OUT: usize>(codes: &[i32; 256]) -> [u8; OUT] {
    let mut out = [0_u8; OUT];
    for (index, code) in codes.iter().enumerate() {
        for bit in 0..BITS {
            if (code >> bit) & 1 == 1 {
                let position = index * BITS + bit;
                out[position / 8] |= 1 << (position % 8);
            }
        }
    }
    out
}

/// Unpacks fixed-width coefficient codes from a byte buffer.
fn unpack_codes<const BITS: usize>(bytes: &[u8]) -> [i32; 256] {
    let mut out = [0_i32; 256];
    for (index, slot) in out.iter_mut().enumerate() {
        let mut code = 0_i32;
        for bit in 0..BITS {
            let position = index * BITS + bit;
            let raw = (bytes[position / 8] >> (position % 8)) & 1;
            code += i32::from(raw) * (1_i32 << bit);
        }
        *slot = code;
    }
    out
}

/// Maps a field element in `[0, q)` to its signed representative.
fn signed(value: i32) -> i32 {
    if value > Q / 2 {
        value - Q
    } else {
        value
    }
}

/// `SimpleBitPack` for ten-bit high bits of `t`.
#[must_use]
pub(crate) fn pack_high(coefficients: &[i32; 256]) -> [u8; 320] {
    pack_codes::<10, 320>(coefficients)
}

/// `SimpleBitUnpack` for ten-bit high bits of `t`.
#[must_use]
pub(crate) fn unpack_high(bytes: &[u8; 320]) -> [i32; 256] {
    unpack_codes::<10>(bytes)
}

/// `BitPack(w, eta, eta)` with `eta = 4`.
#[must_use]
pub(crate) fn pack_short(coefficients: &[i32; 256]) -> [u8; 128] {
    let mut codes = [0_i32; 256];
    for (slot, value) in codes.iter_mut().zip(coefficients) {
        *slot = 4 - signed(*value);
    }
    pack_codes::<4, 128>(&codes)
}

/// `BitUnpack(v, eta, eta)` with `eta = 4`.
#[must_use]
pub(crate) fn unpack_short(bytes: &[u8; 128]) -> [i32; 256] {
    let mut out = unpack_codes::<4>(bytes);
    for slot in &mut out {
        *slot = 4 - *slot;
    }
    out
}

/// `BitPack(w, 2^12 - 1, 2^12)` for the low bits of `t`.
#[must_use]
pub(crate) fn pack_low(coefficients: &[i32; 256]) -> [u8; 416] {
    let mut codes = [0_i32; 256];
    for (slot, value) in codes.iter_mut().zip(coefficients) {
        *slot = 4096 - signed(*value);
    }
    pack_codes::<13, 416>(&codes)
}

/// `BitUnpack(v, 2^12 - 1, 2^12)` for the low bits of `t`.
#[must_use]
pub(crate) fn unpack_low(bytes: &[u8; 416]) -> [i32; 256] {
    let mut out = unpack_codes::<13>(bytes);
    for slot in &mut out {
        *slot = 4096 - *slot;
    }
    out
}

/// `BitPack(w, gamma1 - 1, gamma1)` for the signature response.
#[must_use]
pub(crate) fn pack_response(coefficients: &[i32; 256]) -> [u8; 640] {
    let mut codes = [0_i32; 256];
    for (slot, value) in codes.iter_mut().zip(coefficients) {
        *slot = 524_288 - signed(*value);
    }
    pack_codes::<20, 640>(&codes)
}

/// `BitUnpack(v, gamma1 - 1, gamma1)` for the signature response.
#[must_use]
pub(crate) fn unpack_response(bytes: &[u8; 640]) -> [i32; 256] {
    let mut out = unpack_codes::<20>(bytes);
    for slot in &mut out {
        *slot = 524_288 - *slot;
    }
    out
}

/// `SimpleBitPack` for four-bit commitment coordinates (algorithm 28).
#[must_use]
pub(crate) fn w1_encode(vector: &[DsaPoly; K]) -> [u8; K * 128] {
    let mut out = [0_u8; K * 128];
    for (index, poly) in vector.iter().enumerate() {
        let block = pack_codes::<4, 128>(poly.as_array());
        out[index * 128..(index + 1) * 128].copy_from_slice(&block);
    }
    out
}

/// Packs the sparse hint vector (algorithm 20).
#[must_use]
pub(crate) fn hint_pack(hint: &[[u8; 256]; K]) -> [u8; HINT_LEN] {
    let mut out = [0_u8; HINT_LEN];
    let mut written = 0_usize;
    for (index, poly) in hint.iter().enumerate() {
        for (position, flag) in poly.iter().enumerate() {
            if *flag != 0 {
                out[written] = u8::try_from(position).unwrap_or(255);
                written += 1;
            }
        }
        out[55 + index] = u8::try_from(written).unwrap_or(255);
    }
    out
}

/// Unpacks a hint vector, rejecting malformed encodings (algorithm 21).
#[must_use]
pub(crate) fn hint_unpack(bytes: &[u8; HINT_LEN]) -> Option<[[u8; 256]; K]> {
    let mut hint = [[0_u8; 256]; K];
    let mut read = 0_usize;
    for index in 0..K {
        let end = usize::from(bytes[55 + index]);
        if end < read || end > 55 {
            return None;
        }
        let first = read;
        while read < end {
            if read > first && bytes[read - 1] >= bytes[read] {
                return None;
            }
            let position = usize::from(bytes[read]);
            if position >= 256 {
                return None;
            }
            hint[index][position] = 1;
            read += 1;
        }
    }
    if bytes[read..55].iter().any(|byte| *byte != 0) {
        return None;
    }
    Some(hint)
}

/// Encodes a public key (algorithm 22).
#[must_use]
pub(crate) fn pk_encode(rho: &[u8; 32], high: &[DsaPoly; K]) -> [u8; PK_LEN] {
    let mut out = [0_u8; PK_LEN];
    out[..32].copy_from_slice(rho);
    for (index, poly) in high.iter().enumerate() {
        let block = pack_high(poly.as_array());
        out[32 + index * 320..32 + (index + 1) * 320].copy_from_slice(&block);
    }
    out
}

/// Decodes a public key (algorithm 23).
#[must_use]
pub(crate) fn pk_decode(bytes: &[u8; PK_LEN]) -> ([u8; 32], [DsaPoly; K]) {
    let mut rho = [0_u8; 32];
    rho.copy_from_slice(&bytes[..32]);
    let mut high = [DsaPoly::zero(); K];
    for (index, poly) in high.iter_mut().enumerate() {
        let mut block = [0_u8; 320];
        block.copy_from_slice(&bytes[32 + index * 320..32 + (index + 1) * 320]);
        *poly = DsaPoly::from_coefficients(unpack_high(&block));
    }
    (rho, high)
}

/// Encodes a signing key (algorithm 24).
#[must_use]
pub(crate) fn sk_encode(
    rho: &[u8; 32],
    private_seed: &[u8; 32],
    key_hash: &[u8; 64],
    first: &[DsaPoly; L],
    second: &[DsaPoly; K],
    low: &[DsaPoly; K],
) -> [u8; SK_LEN] {
    let mut out = [0_u8; SK_LEN];
    out[..32].copy_from_slice(rho);
    out[32..64].copy_from_slice(private_seed);
    out[64..128].copy_from_slice(key_hash);
    let mut at = 128;
    for poly in first {
        let block = pack_short(poly.as_array());
        out[at..at + 128].copy_from_slice(&block);
        at += 128;
    }
    for poly in second {
        let block = pack_short(poly.as_array());
        out[at..at + 128].copy_from_slice(&block);
        at += 128;
    }
    for poly in low {
        let block = pack_low(poly.as_array());
        out[at..at + 416].copy_from_slice(&block);
        at += 416;
    }
    out
}

/// Decodes a signing key (algorithm 25).
#[must_use]
pub(crate) fn sk_decode(bytes: &[u8; SK_LEN]) -> DecodedSecretKey {
    let mut rho = [0_u8; 32];
    rho.copy_from_slice(&bytes[..32]);
    let mut private_seed = [0_u8; 32];
    private_seed.copy_from_slice(&bytes[32..64]);
    let mut key_hash = [0_u8; 64];
    key_hash.copy_from_slice(&bytes[64..128]);
    let mut first = [DsaPoly::zero(); L];
    let mut second = [DsaPoly::zero(); K];
    let mut low = [DsaPoly::zero(); K];
    let mut at = 128;
    for slot in &mut first {
        let mut block = [0_u8; 128];
        block.copy_from_slice(&bytes[at..at + 128]);
        *slot = DsaPoly::from_coefficients(unpack_short(&block));
        at += 128;
    }
    for slot in &mut second {
        let mut block = [0_u8; 128];
        block.copy_from_slice(&bytes[at..at + 128]);
        *slot = DsaPoly::from_coefficients(unpack_short(&block));
        at += 128;
    }
    for slot in &mut low {
        let mut block = [0_u8; 416];
        block.copy_from_slice(&bytes[at..at + 416]);
        *slot = DsaPoly::from_coefficients(unpack_low(&block));
        at += 416;
    }
    (rho, private_seed, key_hash, first, second, low)
}

/// Encodes a signature (algorithm 26).
#[must_use]
pub(crate) fn sig_encode(challenge: &[u8; 48], response: &[DsaPoly; L], hint: &[[u8; 256]; K]) -> [u8; SIG_LEN] {
    let mut out = [0_u8; SIG_LEN];
    out[..48].copy_from_slice(challenge);
    let mut at = 48;
    for poly in response {
        let block = pack_response(poly.as_array());
        out[at..at + 640].copy_from_slice(&block);
        at += 640;
    }
    let block = hint_pack(hint);
    out[at..].copy_from_slice(&block);
    out
}

/// Decodes a signature, rejecting malformed hints (algorithm 27).
#[must_use]
pub(crate) fn sig_decode(bytes: &[u8; SIG_LEN]) -> Option<DecodedSignature> {
    let mut challenge = [0_u8; 48];
    challenge.copy_from_slice(&bytes[..48]);
    let mut response = [DsaPoly::zero(); L];
    let mut at = 48;
    for slot in &mut response {
        let mut block = [0_u8; 640];
        block.copy_from_slice(&bytes[at..at + 640]);
        *slot = DsaPoly::from_coefficients(unpack_response(&block));
        at += 640;
    }
    let mut hint_bytes = [0_u8; HINT_LEN];
    hint_bytes.copy_from_slice(&bytes[at..]);
    let hint = hint_unpack(&hint_bytes)?;
    Some((challenge, response, hint))
}

#[cfg(test)]
mod tests {
    use super::{DsaPoly, hint_pack, hint_unpack, pack_high, pack_short, sig_decode, sig_encode, unpack_high, unpack_short};

    #[test]
    fn packed_roundtrips_cover_every_width() {
        let mut values = [0_i32; 256];
        for (index, slot) in values.iter_mut().enumerate() {
            *slot = i32::try_from(index % 1024).unwrap_or(0);
        }
        assert_eq!(unpack_high(&pack_high(&values)), values, "ten bits");
        let mut short = values;
        for slot in &mut short {
            *slot = index_mod(*slot, 9) - 4;
        }
        assert_eq!(unpack_short(&pack_short(&short)), short, "four bits");
    }

    fn index_mod(value: i32, modulus: i32) -> i32 {
        value.rem_euclid(modulus)
    }

    #[test]
    fn hint_roundtrip_and_malformed_rejection() {
        let mut hint = [[0_u8; 256]; 6];
        hint[0][3] = 1;
        hint[0][200] = 1;
        hint[2][255] = 1;
        let packed = hint_pack(&hint);
        assert_eq!(hint_unpack(&packed), Some(hint), "round trip");
        let mut broken = packed;
        broken[1] = 0;
        assert_eq!(hint_unpack(&broken), None, "non-increasing positions");
    }

    #[test]
    fn signature_roundtrip() {
        let challenge = [5_u8; 48];
        let response = [DsaPoly::zero(); 5];
        let hint = [[0_u8; 256]; 6];
        let signature = sig_encode(&challenge, &response, &hint);
        let (back_challenge, back_response, back_hint) = sig_decode(&signature).expect("valid signature");
        assert_eq!(back_challenge, challenge, "challenge");
        assert_eq!(back_response, response, "response");
        assert_eq!(back_hint, hint, "hint");
    }
}
