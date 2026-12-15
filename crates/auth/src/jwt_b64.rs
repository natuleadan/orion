//! Base64url helpers and the JWT fuzz replay entry.

use alloc::string::String;
use alloc::vec::Vec;

use super::{AccessFailure, JwtReplay, replay_jwt};

/// Encodes `input` as unpadded Base64url.
pub fn b64url_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    let mut i = 0_usize;
    while i + 3 <= input.len() {
        let n = (u32::from(input[i]) << 16)
            | (u32::from(input[i + 1]) << 8)
            | u32::from(input[i + 2]);
        out.push(char::from(TABLE[usize::try_from((n >> 18) & 0x3f).unwrap_or(0)]));
        out.push(char::from(TABLE[usize::try_from((n >> 12) & 0x3f).unwrap_or(0)]));
        out.push(char::from(TABLE[usize::try_from((n >> 6) & 0x3f).unwrap_or(0)]));
        out.push(char::from(TABLE[usize::try_from(n & 0x3f).unwrap_or(0)]));
        i += 3;
    }
    let rem = input.len() - i;
    if rem == 1 {
        let n = u32::from(input[i]) << 16;
        out.push(char::from(TABLE[usize::try_from((n >> 18) & 0x3f).unwrap_or(0)]));
        out.push(char::from(TABLE[usize::try_from((n >> 12) & 0x3f).unwrap_or(0)]));
    } else if rem == 2 {
        let n = (u32::from(input[i]) << 16) | (u32::from(input[i + 1]) << 8);
        out.push(char::from(TABLE[usize::try_from((n >> 18) & 0x3f).unwrap_or(0)]));
        out.push(char::from(TABLE[usize::try_from((n >> 12) & 0x3f).unwrap_or(0)]));
        out.push(char::from(TABLE[usize::try_from((n >> 6) & 0x3f).unwrap_or(0)]));
    }
    out
}
/// Decodes unpadded Base64url, rejecting non-canonical trailing bits.
///
/// # Errors
///
/// Returns [`AccessFailure::InvalidToken`] on invalid characters, lengths, or non-zero padding bits.
pub fn b64url_decode(input: &str) -> Result<Vec<u8>, AccessFailure> {
    if input.len() % 4 == 1 {
        return Err(AccessFailure::InvalidToken);
    }
    let mut out = Vec::with_capacity((input.len() * 3) / 4);
    let bytes = input.as_bytes();
    let mut idx = 0_usize;
    while idx < bytes.len() {
        let chunk_len = (bytes.len() - idx).min(4);
        let s0 = decode_b64_char(bytes[idx])?;
        let s1 = decode_b64_char(bytes[idx + 1])?;
        if chunk_len == 2 && (s1 & 0x0f) != 0 {
            return Err(AccessFailure::InvalidToken);
        }
        out.push((s0 << 2) | (s1 >> 4));
        if chunk_len >= 3 {
            let s2 = decode_b64_char(bytes[idx + 2])?;
            if chunk_len == 3 && (s2 & 0x03) != 0 {
                return Err(AccessFailure::InvalidToken);
            }
            out.push((s1 << 4) | (s2 >> 2));
            if chunk_len == 4 {
                let s3 = decode_b64_char(bytes[idx + 3])?;
                out.push((s2 << 6) | s3);
            }
        }
        idx += 4;
    }
    Ok(out)
}
const fn decode_b64_char(b: u8) -> Result<u8, AccessFailure> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'-' => Ok(62),
        b'_' => Ok(63),
        _ => Err(AccessFailure::InvalidToken),
    }
}
/// Fuzz-target entry helper for `fuzz_jwt_verify`.
///
/// Returns the observable replay outcome so frozen seeds can assert behavior.
#[must_use]
pub fn fuzz_parse_jwt(data: &[u8]) -> Option<JwtReplay> {
    replay_jwt(data)
}
