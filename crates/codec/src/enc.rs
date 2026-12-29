//! Unified RFC 4648 Base32 and RFC 3986 percent-encoding primitives (`#![no_std]` + `alloc`).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// RFC 4648 Base32 alphabet and padding variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Base32Alphabet {
    /// RFC 4648 standard alphabet (`A-Z`, `2-7`) with `=` padding.
    Standard,
    /// RFC 4648 standard alphabet without `=` padding.
    StandardNoPad,
    /// RFC 4648 extended hex alphabet (`0-9`, `A-V`) with `=` padding.
    Hex,
    /// RFC 4648 extended hex alphabet without `=` padding.
    HexNoPad,
}

/// RFC 3986 percent-encoding profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum UriPercentProfile {
    /// Strict RFC 3986 unreserved set (`A-Z a-z 0-9 - . _ ~`).
    Strict,
    /// URI path segment safe set (adds `/` and `:`).
    PathSegment,
    /// Query value safe set (keeps unreserved).
    QueryValue,
    /// `application/x-www-form-urlencoded` (encodes space as `+`).
    FormUrlEncoded,
}

/// Error returned by Base32 or percent decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EncError {
    /// Encountered an invalid alphabet or hex digit.
    InvalidCharacter,
    /// Input length or padding placement is invalid.
    InvalidLength,
    /// Trailing unused bits in the final Base32 quantum are non-zero (RFC 4648 §3.5).
    NonZeroTrailingBits,
    /// Decoded bytes are not valid UTF-8.
    InvalidUtf8,
}

impl fmt::Display for EncError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCharacter => f.write_str("invalid encoded character"),
            Self::InvalidLength => f.write_str("invalid encoded length or padding"),
            Self::NonZeroTrailingBits => f.write_str("non-zero trailing bits in base32 quantum"),
            Self::InvalidUtf8 => f.write_str("percent-decoded bytes are not valid UTF-8"),
        }
    }
}

impl core::error::Error for EncError {}

const B32_STD: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const B32_HEX: &[u8; 32] = b"0123456789ABCDEFGHIJKLMNOPQRSTUV";

/// Encodes `input` into Base32 using `alphabet`.
#[must_use]
pub fn encode_base32(input: &[u8], alphabet: Base32Alphabet) -> String {
    let table = match alphabet {
        Base32Alphabet::Standard | Base32Alphabet::StandardNoPad => B32_STD,
        Base32Alphabet::Hex | Base32Alphabet::HexNoPad => B32_HEX,
    };
    let padded = matches!(alphabet, Base32Alphabet::Standard | Base32Alphabet::Hex);
    let mut out = String::with_capacity(input.len().div_ceil(5) * 8);
    for chunk in input.chunks(5) {
        let mut buf = [0_u8; 5];
        buf[..chunk.len()].copy_from_slice(chunk);
        let bits = (u64::from(buf[0]) << 32)
            | (u64::from(buf[1]) << 24)
            | (u64::from(buf[2]) << 16)
            | (u64::from(buf[3]) << 8)
            | u64::from(buf[4]);
        let chars_needed = match chunk.len() {
            1 => 2,
            2 => 4,
            3 => 5,
            4 => 7,
            _ => 8,
        };
        for i in 0..chars_needed {
            let shift = 35 - i * 5;
            let idx = usize::try_from((bits >> shift) & 0x1f).unwrap_or(0);
            out.push(char::from(table[idx]));
        }
        if padded {
            for _ in chars_needed..8 {
                out.push('=');
            }
        }
    }
    out
}

/// Decodes a Base32 string under `alphabet`, strictly rejecting non-zero trailing bits.
///
/// # Errors
///
/// Returns [`EncError`] on invalid characters, invalid quantum length, or non-zero trailing bits.
pub fn decode_base32(input: &str, alphabet: Base32Alphabet) -> Result<Vec<u8>, EncError> {
    let padded = matches!(alphabet, Base32Alphabet::Standard | Base32Alphabet::Hex);
    let bytes = input.as_bytes();
    let trimmed = if padded {
        if !bytes.len().is_multiple_of(8) {
            return Err(EncError::InvalidLength);
        }
        let mut end = bytes.len();
        while end > 0 && bytes[end - 1] == b'=' {
            end -= 1;
        }
        if bytes.len() - end > 6 {
            return Err(EncError::InvalidLength);
        }
        &bytes[..end]
    } else {
        if bytes.contains(&b'=') {
            return Err(EncError::InvalidCharacter);
        }
        bytes
    };

    let rem = trimmed.len() % 8;
    if matches!(rem, 1 | 3 | 6) {
        return Err(EncError::InvalidLength);
    }

    let mut out = Vec::with_capacity((trimmed.len() * 5) / 8);
    for chunk in trimmed.chunks(8) {
        let mut acc = 0_u64;
        for &b in chunk {
            let val = decode_b32_digit(b, alphabet).ok_or(EncError::InvalidCharacter)?;
            acc = (acc << 5) | u64::from(val);
        }
        let (byte_count, extra_bits) = match chunk.len() {
            8 => (5_usize, 0_u32),
            7 => (4, 3),
            5 => (3, 1),
            4 => (2, 4),
            2 => (1, 2),
            _ => return Err(EncError::InvalidLength),
        };
        if extra_bits > 0 && (acc & ((1_u64 << extra_bits) - 1)) != 0 {
            return Err(EncError::NonZeroTrailingBits);
        }
        acc >>= extra_bits;
        for shift in (0..byte_count).rev() {
            let byte = u8::try_from((acc >> (shift * 8)) & 0xff).unwrap_or(0);
            out.push(byte);
        }
    }
    Ok(out)
}

const fn decode_b32_digit(b: u8, alphabet: Base32Alphabet) -> Option<u8> {
    match alphabet {
        Base32Alphabet::Standard | Base32Alphabet::StandardNoPad => match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'2'..=b'7' => Some(b - b'2' + 26),
            _ => None,
        },
        Base32Alphabet::Hex | Base32Alphabet::HexNoPad => match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'A'..=b'V' => Some(b - b'A' + 10),
            _ => None,
        },
    }
}

/// Percent-encodes `input` according to `profile`.
#[must_use]
pub fn percent_encode(input: &str, profile: UriPercentProfile) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        let unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~');
        let keep = match profile {
            UriPercentProfile::Strict
            | UriPercentProfile::QueryValue
            | UriPercentProfile::FormUrlEncoded => unreserved,
            UriPercentProfile::PathSegment => unreserved || matches!(b, b'/' | b':'),
        };
        if keep {
            out.push(char::from(b));
        } else if profile == UriPercentProfile::FormUrlEncoded && b == b' ' {
            out.push('+');
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 0x0f)]));
        }
    }
    out
}

/// Strictly percent-decodes `input` into a UTF-8 `String` (decoding `+` as space for [`UriPercentProfile::FormUrlEncoded`]).
///
/// # Errors
///
/// Returns [`EncError::InvalidCharacter`], [`EncError::InvalidLength`], or [`EncError::InvalidUtf8`].
pub fn percent_decode(input: &str, profile: UriPercentProfile) -> Result<String, EncError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0_usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' {
            let hi = decode_hex_nibble(*bytes.get(i + 1).ok_or(EncError::InvalidLength)?)
                .ok_or(EncError::InvalidCharacter)?;
            let lo = decode_hex_nibble(*bytes.get(i + 2).ok_or(EncError::InvalidLength)?)
                .ok_or(EncError::InvalidCharacter)?;
            out.push((hi << 4) | lo);
            i += 3;
        } else if profile == UriPercentProfile::FormUrlEncoded && b == b'+' {
            out.push(b' ');
            i += 1;
        } else {
            out.push(b);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_e| EncError::InvalidUtf8)
}

const fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_rfc4648_vectors_and_non_zero_trailing_bits_rejected() {
        assert_eq!(encode_base32(b"foobar", Base32Alphabet::Standard), "MZXW6YTBOI======");
        assert_eq!(
            decode_base32("MZXW6YTBOI======", Base32Alphabet::Standard).expect("dec"),
            b"foobar"
        );
        assert_eq!(encode_base32(b"foobar", Base32Alphabet::HexNoPad), "CPNMUOJ1E8");
        assert_eq!(
            decode_base32("CPNMUOJ1E8", Base32Alphabet::HexNoPad).expect("hex dec"),
            b"foobar"
        );
        // 'M' 'Z' = 12, 25 -> 2 chars = 10 bits, 2 trailing bits = 0b01 (non-zero!)
        assert_eq!(
            decode_base32("MZ======", Base32Alphabet::Standard),
            Err(EncError::NonZeroTrailingBits)
        );
    }

    #[test]
    fn percent_encode_and_decode_modes() {
        assert_eq!(percent_encode("a b/c", UriPercentProfile::Strict), "a%20b%2Fc");
        assert_eq!(percent_encode("a b/c", UriPercentProfile::PathSegment), "a%20b/c");
        assert_eq!(percent_encode("a b+c", UriPercentProfile::FormUrlEncoded), "a+b%2Bc");
        assert_eq!(
            percent_decode("a+b%2Bc", UriPercentProfile::FormUrlEncoded).expect("form"),
            "a b+c"
        );
        assert_eq!(
            percent_decode("%2", UriPercentProfile::Strict),
            Err(EncError::InvalidLength)
        );
    }
}
