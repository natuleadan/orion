//! Lowercase hexadecimal encoding and strict decoding (`no_std` + `alloc`).

use alloc::string::String;
use alloc::vec::Vec;

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Encodes `bytes` as lowercase hexadecimal without separators.
#[must_use]
pub fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        out.push(char::from(HEX_LOWER[usize::from(byte >> 4)]));
        out.push(char::from(HEX_LOWER[usize::from(byte & 0x0f)]));
    }
    out
}

/// Decodes an even-length hexadecimal string (upper or lower case) into bytes.
///
/// Returns `None` if `input` has odd length or contains any non-hex ASCII byte.
#[must_use]
pub fn decode_hex(input: &str) -> Option<Vec<u8>> {
    let raw = input.as_bytes();
    if !raw.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(raw.len() / 2);
    for pair in raw.as_chunks::<2>().0 {
        let hi = decode_nibble(pair[0])?;
        let lo = decode_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

const fn decode_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{decode_hex, encode_hex};

    #[test]
    fn round_trips_bytes_and_accepts_uppercase() {
        let sample = [0x00_u8, 0x0f, 0xa5, 0xff];
        let encoded = encode_hex(&sample);
        assert_eq!(encoded, "000fa5ff");
        assert_eq!(decode_hex(&encoded).as_deref(), Some(sample.as_slice()));
        assert_eq!(decode_hex("000FA5FF").as_deref(), Some(sample.as_slice()));
        assert_eq!(decode_hex("").as_deref(), Some([].as_slice()));
    }

    #[test]
    fn rejects_odd_length_and_invalid_characters() {
        assert!(decode_hex("abc").is_none());
        assert!(decode_hex("zz").is_none());
        assert!(decode_hex("0g").is_none());
    }
}
