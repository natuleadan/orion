//! Lowercase hexadecimal encoding and strict decoding, including constant-time
//! branchless codecs (`no_std`, zero lookup tables).

#[cfg(feature = "alloc")]
use alloc::string::String;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;

use crate::error::CryptoError;

/// Encodes `src` into `dst` as lowercase hexadecimal without branches or lookup tables.
///
/// # Errors
///
/// Returns [`CryptoError::InvalidLength`] if `dst.len() != src.len() * 2`.
pub fn ct_hex_encode_into(src: &[u8], dst: &mut [u8]) -> Result<usize, CryptoError> {
    let expected = src.len().checked_mul(2).ok_or(CryptoError::InvalidLength)?;
    if dst.len() != expected {
        return Err(CryptoError::InvalidLength);
    }
    for (i, &byte) in src.iter().enumerate() {
        dst[i * 2] = ct_encode_nibble(byte >> 4);
        dst[i * 2 + 1] = ct_encode_nibble(byte & 0x0f);
    }
    Ok(expected)
}

/// Decodes even-length hexadecimal ASCII bytes in `src` into `dst` in constant time.
///
/// Accepts both lowercase and uppercase ASCII hex digits; rejects any invalid
/// byte without leaking the failing offset.
///
/// # Errors
///
/// Returns [`CryptoError::InvalidLength`] when `src.len()` is odd or
/// `dst.len() != src.len() / 2`, or [`CryptoError::InvalidCiphertext`] when any
/// byte is not a valid ASCII hex digit.
pub fn ct_hex_decode_into(src: &[u8], dst: &mut [u8]) -> Result<usize, CryptoError> {
    if !src.len().is_multiple_of(2) || dst.len() != src.len() / 2 {
        return Err(CryptoError::InvalidLength);
    }
    let mut all_valid = 0xff_u8;
    for (slot, pair) in dst.iter_mut().zip(src.as_chunks::<2>().0) {
        let (hi, hi_ok) = ct_decode_nibble(pair[0]);
        let (lo, lo_ok) = ct_decode_nibble(pair[1]);
        all_valid &= hi_ok & lo_ok;
        *slot = (hi << 4) | lo;
    }
    if all_valid != 0xff {
        crate::ct::zeroize_slice(dst);
        return Err(CryptoError::InvalidCiphertext);
    }
    Ok(dst.len())
}

/// Branchless arithmetic nibble-to-lowercase-ASCII conversion.
const fn ct_encode_nibble(nibble: u8) -> u8 {
    let n = nibble & 0x0f;
    // When n >= 10, (9 - n) wraps to a negative byte whose top bit is 1.
    let alpha_mask = 9_u8.wrapping_sub(n) >> 7;
    n.wrapping_add(b'0').wrapping_add(alpha_mask.wrapping_mul(39))
}

/// Branchless ASCII-hex-to-nibble conversion returning `(value, 0xff_if_valid_else_0x00)`.
const fn ct_decode_nibble(byte: u8) -> (u8, u8) {
    let digit_mask = ct_in_range(byte, b'0', b'9');
    let lower_mask = ct_in_range(byte, b'a', b'f');
    let upper_mask = ct_in_range(byte, b'A', b'F');

    let digit_val = byte.wrapping_sub(b'0') & digit_mask;
    let lower_val = byte.wrapping_sub(b'a').wrapping_add(10) & lower_mask;
    let upper_val = byte.wrapping_sub(b'A').wrapping_add(10) & upper_mask;

    (digit_val | lower_val | upper_val, digit_mask | lower_mask | upper_mask)
}

/// Returns `0xff` iff `lo <= byte <= hi`, else `0x00`, without branches.
const fn ct_in_range(byte: u8, lo: u8, hi: u8) -> u8 {
    let val = u16::from_le_bytes([byte, 0]);
    let low = u16::from_le_bytes([lo, 0]);
    let high = u16::from_le_bytes([hi, 0]);
    let below_lo = val.wrapping_sub(low) >> 15;
    let above_hi = high.wrapping_sub(val) >> 15;
    let invalid = (below_lo | above_hi) & 1;
    let valid = 1_u16.wrapping_sub(invalid);
    valid.wrapping_neg().to_le_bytes()[0]
}

/// Encodes `bytes` as lowercase hexadecimal without separators.
#[cfg(feature = "alloc")]
#[must_use]
pub fn encode_hex(bytes: &[u8]) -> String {
    let mut out = alloc::vec![0_u8; bytes.len().saturating_mul(2)];
    let _ = ct_hex_encode_into(bytes, &mut out);
    String::from_utf8(out).unwrap_or_default()
}

/// Decodes an even-length hexadecimal string (upper or lower case) into bytes.
///
/// Returns `None` if `input` has odd length or contains any non-hex ASCII byte.
#[cfg(feature = "alloc")]
#[must_use]
pub fn decode_hex(input: &str) -> Option<Vec<u8>> {
    let raw = input.as_bytes();
    if !raw.len().is_multiple_of(2) {
        return None;
    }
    let mut out = alloc::vec![0_u8; raw.len() / 2];
    ct_hex_decode_into(raw, &mut out).ok()?;
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::{ct_hex_decode_into, ct_hex_encode_into};
    #[cfg(feature = "alloc")]
    use super::{decode_hex, encode_hex};

    #[test]
    fn ct_hex_roundtrips_all_byte_values() {
        let mut all = [0_u8; 256];
        for (i, slot) in all.iter_mut().enumerate() {
            *slot = u8::try_from(i).expect("byte");
        }
        let mut encoded = [0_u8; 512];
        assert_eq!(ct_hex_encode_into(&all, &mut encoded), Ok(512));
        let mut decoded = [0_u8; 256];
        assert_eq!(ct_hex_decode_into(&encoded, &mut decoded), Ok(256));
        assert_eq!(decoded, all);
    }

    #[test]
    fn ct_hex_rejects_invalid_and_wipes_output() {
        let mut dst = [0xaa_u8; 2];
        assert!(ct_hex_decode_into(b"00gg", &mut dst).is_err());
        assert_eq!(dst, [0_u8; 2], "failed decode must wipe destination");
        assert!(ct_hex_decode_into(b"abc", &mut dst).is_err());
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn round_trips_bytes_and_accepts_uppercase() {
        let sample = [0x00_u8, 0x0f, 0xa5, 0xff];
        let encoded = encode_hex(&sample);
        assert_eq!(encoded, "000fa5ff");
        assert_eq!(decode_hex(&encoded).as_deref(), Some(sample.as_slice()));
        assert_eq!(decode_hex("000FA5FF").as_deref(), Some(sample.as_slice()));
        assert_eq!(decode_hex("").as_deref(), Some([].as_slice()));
        assert!(decode_hex("abc").is_none());
        assert!(decode_hex("zz").is_none());
        assert!(decode_hex("0g").is_none());
    }
}
