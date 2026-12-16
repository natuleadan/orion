//! Canonical Base64 and Base64url encoding/decoding (`#![no_std] + alloc`).

use alloc::string::String;
use alloc::vec::Vec;

use crate::error::CryptoError;

const STD_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

#[derive(Clone, Copy)]
enum Padding {
    Equals,
    None,
}

#[derive(Clone, Copy)]
enum Alphabet {
    Standard,
    UrlSafe,
}

/// Encodes `input` using standard padded Base64.
///
/// # Examples
///
/// ```
/// use orion_crypto::{encode_base64, decode_base64};
///
/// let encoded = encode_base64(b"orion");
/// assert_eq!(encoded, "b3Jpb24=");
/// assert_eq!(decode_base64(&encoded).expect("decode"), b"orion");
/// ```
pub fn encode_base64(input: &[u8]) -> String {
    encode_with(input, STD_ALPHABET, Padding::Equals)
}

/// Encodes `input` using unpadded Base64url.
///
/// # Examples
///
/// ```
/// use orion_crypto::{encode_base64url, decode_base64url};
///
/// let encoded = encode_base64url(b"\xfb\xff");
/// assert_eq!(encoded, "-_8");
/// assert_eq!(decode_base64url(&encoded).expect("decode"), b"\xfb\xff");
/// ```
pub fn encode_base64url(input: &[u8]) -> String {
    encode_with(input, URL_ALPHABET, Padding::None)
}

/// Decodes padded or unpadded standard Base64 while rejecting non-canonical trailing bits.
///
/// # Errors
///
/// Returns [`CryptoError::InvalidBase64`] on invalid characters, invalid padding, or non-zero trailing bits.
pub fn decode_base64(input: &str) -> Result<Vec<u8>, CryptoError> {
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    let trimmed = if bytes.contains(&b'=') {
        if !bytes.len().is_multiple_of(4) {
            return Err(CryptoError::InvalidBase64);
        }
        let mut pad_count = 0_usize;
        if bytes.ends_with(b"==") {
            pad_count = 2;
        } else if bytes.ends_with(b"=") {
            pad_count = 1;
        }
        if pad_count == 0 {
            return Err(CryptoError::InvalidBase64);
        }
        &bytes[..bytes.len() - pad_count]
    } else {
        bytes
    };
    decode_unpadded(trimmed, Alphabet::Standard)
}

/// Decodes unpadded Base64url while rejecting padding and non-canonical trailing bits.
///
/// # Errors
///
/// Returns [`CryptoError::InvalidBase64`] on padding, invalid characters, or non-zero trailing bits.
pub fn decode_base64url(input: &str) -> Result<Vec<u8>, CryptoError> {
    decode_unpadded(input.as_bytes(), Alphabet::UrlSafe)
}

fn encode_with(input: &[u8], alphabet: &[u8; 64], padding: Padding) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        let combined = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        let i0 = usize::from(u8::try_from((combined >> 18) & 0x3f).unwrap_or(0));
        let i1 = usize::from(u8::try_from((combined >> 12) & 0x3f).unwrap_or(0));
        let i2 = usize::from(u8::try_from((combined >> 6) & 0x3f).unwrap_or(0));
        let i3 = usize::from(u8::try_from(combined & 0x3f).unwrap_or(0));
        out.push(char::from(alphabet[i0]));
        out.push(char::from(alphabet[i1]));
        if chunk.len() > 1 {
            out.push(char::from(alphabet[i2]));
        } else if matches!(padding, Padding::Equals) {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(alphabet[i3]));
        } else if matches!(padding, Padding::Equals) {
            out.push('=');
        }
    }
    out
}

fn decode_unpadded(bytes: &[u8], alphabet: Alphabet) -> Result<Vec<u8>, CryptoError> {
    if bytes.len() % 4 == 1 {
        return Err(CryptoError::InvalidBase64);
    }
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    for chunk in bytes.chunks(4) {
        let mut vals = [0_u8; 4];
        for (idx, &ch) in chunk.iter().enumerate() {
            vals[idx] = decode_char(ch, alphabet)?;
        }
        match chunk.len() {
            4 => {
                out.push((vals[0] << 2) | (vals[1] >> 4));
                out.push((vals[1] << 4) | (vals[2] >> 2));
                out.push((vals[2] << 6) | vals[3]);
            }
            3 => {
                if (vals[2] & 0x03) != 0 {
                    return Err(CryptoError::InvalidBase64);
                }
                out.push((vals[0] << 2) | (vals[1] >> 4));
                out.push((vals[1] << 4) | (vals[2] >> 2));
            }
            2 => {
                if (vals[1] & 0x0f) != 0 {
                    return Err(CryptoError::InvalidBase64);
                }
                out.push((vals[0] << 2) | (vals[1] >> 4));
            }
            _ => return Err(CryptoError::InvalidBase64),
        }
    }
    Ok(out)
}

fn decode_char(ch: u8, alphabet: Alphabet) -> Result<u8, CryptoError> {
    match (ch, alphabet) {
        (b'A'..=b'Z', _) => Ok(ch - b'A'),
        (b'a'..=b'z', _) => Ok(ch - b'a' + 26),
        (b'0'..=b'9', _) => Ok(ch - b'0' + 52),
        (b'+', Alphabet::Standard) | (b'-', Alphabet::UrlSafe) => Ok(62),
        (b'/', Alphabet::Standard) | (b'_', Alphabet::UrlSafe) => Ok(63),
        _ => Err(CryptoError::InvalidBase64),
    }
}
