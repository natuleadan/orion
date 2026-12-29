//! Native RFC 8949 CBOR codec decoupled from `JsonValue` (`#![no_std]` + `alloc`).
//!
//! Supports binary byte strings, arbitrary map keys, semantic tags, simple values,
//! RFC 8949 §4.2 deterministic encoding (preferred `f16`/`f32`/`f64`, canonical NaN,
//! bytewise-sorted unique map keys), O(1) anti-bomb allocation pre-checks, and
//! incremental chunked decoding via [`CborStreamDecoder`].

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::cbor_float16::{PreferredFloat, f16_to_f64, select_preferred_float};

#[path = "cbor_stream.rs"]
mod stream;
pub use stream::CborStreamDecoder;

/// Native RFC 8949 CBOR data model.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum CborValue {
    /// Major type 0: unsigned integer `0..=u64::MAX`.
    Unsigned(u64),
    /// Major type 1: negative integer `-1 - n`.
    Negative(i128),
    /// Major type 2: raw byte string.
    Bytes(Vec<u8>),
    /// Major type 3: UTF-8 text string.
    Text(String),
    /// Major type 4: array of CBOR values.
    Array(Vec<Self>),
    /// Major type 5: ordered key-value pairs with arbitrary CBOR keys.
    Map(Vec<(Self, Self)>),
    /// Major type 6: semantic tag wrapping a CBOR item.
    Tag(u64, Box<Self>),
    /// Major type 7: boolean (`20` / `21`).
    Bool(bool),
    /// Major type 7: null (`22`).
    Null,
    /// Major type 7: undefined (`23`).
    Undefined,
    /// Major type 7: unassigned simple value.
    Simple(u8),
    /// Major type 7: IEEE 754 floating-point value (`f16`, `f32`, or `f64`).
    Float(f64),
}

/// Resource limits enforced by native CBOR decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CborLimits {
    /// Maximum encoded input length in bytes.
    pub max_bytes: usize,
    /// Nesting ceiling for arrays, maps, and semantic tags.
    pub max_depth: usize,
    /// Maximum total items decoded across one CBOR value.
    pub max_items: usize,
}

impl Default for CborLimits {
    fn default() -> Self {
        Self {
            max_bytes: 1024 * 1024,
            max_depth: 64,
            max_items: 65_536,
        }
    }
}

/// Error returned by native CBOR encoding or decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CborError {
    /// Input ended before completing a CBOR item.
    Truncated,
    /// Unexpected leftover bytes followed the decoded root value.
    TrailingBytes,
    /// Invalid additional-info byte, indefinite-length misuse, or reserved simple value.
    Malformed,
    /// Text string was not valid UTF-8.
    InvalidUtf8,
    /// Duplicate map key encountered during deterministic encoding.
    DuplicateMapKey,
    /// Configured [`CborLimits`] (or anti-bomb container size check) exceeded.
    LimitExceeded,
}

impl fmt::Display for CborError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("truncated CBOR input"),
            Self::TrailingBytes => f.write_str("trailing bytes after CBOR item"),
            Self::Malformed => f.write_str("malformed CBOR encoding"),
            Self::InvalidUtf8 => f.write_str("invalid UTF-8 in CBOR text string"),
            Self::DuplicateMapKey => f.write_str("duplicate map key in deterministic CBOR"),
            Self::LimitExceeded => f.write_str("CBOR resource limit exceeded"),
        }
    }
}

impl core::error::Error for CborError {}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EncodeOrder {
    Preserve,
    Deterministic,
}

/// Encodes `value` using RFC 8949 §4.2 deterministic CBOR:
/// shortest integer/float encodings, canonical NaN, and bytewise-sorted unique map keys.
///
/// # Errors
///
/// Returns [`CborError::DuplicateMapKey`] if any map contains duplicate encoded keys,
/// or [`CborError::Malformed`] for an out-of-range negative integer.
pub fn encode_cbor_deterministic(value: &CborValue) -> Result<Vec<u8>, CborError> {
    let mut out = Vec::new();
    encode_item(value, &mut out, EncodeOrder::Deterministic)?;
    Ok(out)
}

/// Encodes `value` into CBOR preserving map entry order.
///
/// # Errors
///
/// Returns [`CborError::Malformed`] for an out-of-range negative integer.
pub fn encode_cbor_native(value: &CborValue) -> Result<Vec<u8>, CborError> {
    let mut out = Vec::new();
    encode_item(value, &mut out, EncodeOrder::Preserve)?;
    Ok(out)
}

fn encode_item(value: &CborValue, out: &mut Vec<u8>, order: EncodeOrder) -> Result<(), CborError> {
    match value {
        CborValue::Unsigned(n) => write_head(0, *n, out),
        CborValue::Negative(n) => {
            if *n >= 0 {
                return Err(CborError::Malformed);
            }
            let mag = (-1_i128)
                .checked_sub(*n)
                .and_then(|v| u64::try_from(v).ok())
                .ok_or(CborError::Malformed)?;
            write_head(1, mag, out);
        }
        CborValue::Bytes(bytes) => {
            write_head(2, u64::try_from(bytes.len()).unwrap_or(u64::MAX), out);
            out.extend_from_slice(bytes);
        }
        CborValue::Text(text) => {
            write_head(3, u64::try_from(text.len()).unwrap_or(u64::MAX), out);
            out.extend_from_slice(text.as_bytes());
        }
        CborValue::Array(items) => {
            write_head(4, u64::try_from(items.len()).unwrap_or(u64::MAX), out);
            for item in items {
                encode_item(item, out, order)?;
            }
        }
        CborValue::Map(entries) => {
            write_head(5, u64::try_from(entries.len()).unwrap_or(u64::MAX), out);
            if order == EncodeOrder::Deterministic {
                let mut encoded_pairs: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(entries.len());
                for (k, v) in entries {
                    let mut kb = Vec::new();
                    let mut vb = Vec::new();
                    encode_item(k, &mut kb, EncodeOrder::Deterministic)?;
                    encode_item(v, &mut vb, EncodeOrder::Deterministic)?;
                    encoded_pairs.push((kb, vb));
                }
                // RFC 8949 §4.2.1 bytewise lexicographic order.
                encoded_pairs.sort_by(|(ka, _), (kb, _)| ka.cmp(kb));
                for pair in encoded_pairs.windows(2) {
                    if pair[0].0 == pair[1].0 {
                        return Err(CborError::DuplicateMapKey);
                    }
                }
                for (kb, vb) in encoded_pairs {
                    out.extend_from_slice(&kb);
                    out.extend_from_slice(&vb);
                }
            } else {
                for (k, v) in entries {
                    encode_item(k, out, EncodeOrder::Preserve)?;
                    encode_item(v, out, EncodeOrder::Preserve)?;
                }
            }
        }
        CborValue::Tag(tag, inner) => {
            write_head(6, *tag, out);
            encode_item(inner, out, order)?;
        }
        CborValue::Bool(false) => out.push(0xf4),
        CborValue::Bool(true) => out.push(0xf5),
        CborValue::Null => out.push(0xf6),
        CborValue::Undefined => out.push(0xf7),
        CborValue::Simple(s) => match *s {
            0..=19 => out.push(0xe0 | *s),
            20..=31 => return Err(CborError::Malformed),
            32..=255 => {
                out.push(0xf8);
                out.push(*s);
            }
        },
        CborValue::Float(val) => match select_preferred_float(*val) {
            PreferredFloat::F16(bits) => {
                out.push(0xf9);
                out.extend_from_slice(&bits.to_be_bytes());
            }
            PreferredFloat::F32(bits) => {
                out.push(0xfa);
                out.extend_from_slice(&bits.to_be_bytes());
            }
            PreferredFloat::F64(bits) => {
                out.push(0xfb);
                out.extend_from_slice(&bits.to_be_bytes());
            }
        },
    }
    Ok(())
}

fn write_head(major: u8, val: u64, out: &mut Vec<u8>) {
    let prefix = major << 5;
    if val < 24 {
        out.push(prefix | u8::try_from(val).unwrap_or(0));
    } else if let Ok(v8) = u8::try_from(val) {
        out.push(prefix | 0x18);
        out.push(v8);
    } else if let Ok(v16) = u16::try_from(val) {
        out.push(prefix | 0x19);
        out.extend_from_slice(&v16.to_be_bytes());
    } else if let Ok(v32) = u32::try_from(val) {
        out.push(prefix | 0x1a);
        out.extend_from_slice(&v32.to_be_bytes());
    } else {
        out.push(prefix | 0x1b);
        out.extend_from_slice(&val.to_be_bytes());
    }
}

/// Decodes one complete native CBOR item from `input` under `limits`.
///
/// # Errors
///
/// Returns [`CborError`] on malformed CBOR, trailing bytes, or exceeded limits.
pub fn decode_cbor_native(input: &[u8], limits: CborLimits) -> Result<CborValue, CborError> {
    if input.len() > limits.max_bytes {
        return Err(CborError::LimitExceeded);
    }
    let mut pos = 0_usize;
    let mut items = 0_usize;
    let val = decode_one(input, &mut pos, 0, &mut items, limits)?;
    if pos != input.len() {
        return Err(CborError::TrailingBytes);
    }
    Ok(val)
}

pub(super) fn decode_one(
    input: &[u8],
    pos: &mut usize,
    depth: usize,
    items: &mut usize,
    limits: CborLimits,
) -> Result<CborValue, CborError> {
    if depth > limits.max_depth || *items >= limits.max_items {
        return Err(CborError::LimitExceeded);
    }
    *items += 1;
    let &first = input.get(*pos).ok_or(CborError::Truncated)?;
    *pos += 1;
    let major = first >> 5;
    let ai = first & 0x1f;

    if major == 7 {
        return decode_major_7(input, pos, ai);
    }
    let arg = decode_arg(input, pos, ai)?;
    let remaining = input.len().saturating_sub(*pos);

    match major {
        0 => Ok(CborValue::Unsigned(arg)),
        1 => Ok(CborValue::Negative(-1_i128 - i128::from(arg))),
        2 => {
            let len = usize::try_from(arg).map_err(|_e| CborError::LimitExceeded)?;
            if len > limits.max_bytes {
                return Err(CborError::LimitExceeded);
            }
            if len > remaining {
                return Err(CborError::Truncated);
            }
            let bytes = input[*pos..*pos + len].to_vec();
            *pos += len;
            Ok(CborValue::Bytes(bytes))
        }
        3 => {
            let len = usize::try_from(arg).map_err(|_e| CborError::LimitExceeded)?;
            if len > limits.max_bytes {
                return Err(CborError::LimitExceeded);
            }
            if len > remaining {
                return Err(CborError::Truncated);
            }
            let text = core::str::from_utf8(&input[*pos..*pos + len])
                .map_err(|_e| CborError::InvalidUtf8)?;
            *pos += len;
            Ok(CborValue::Text(String::from(text)))
        }
        4 => {
            let count = usize::try_from(arg).map_err(|_e| CborError::LimitExceeded)?;
            if count > limits.max_items {
                return Err(CborError::LimitExceeded);
            }
            if count > remaining {
                return Err(CborError::Truncated);
            }
            let mut arr = Vec::with_capacity(count);
            for _ in 0..count {
                arr.push(decode_one(input, pos, depth + 1, items, limits)?);
            }
            Ok(CborValue::Array(arr))
        }
        5 => {
            let count = usize::try_from(arg).map_err(|_e| CborError::LimitExceeded)?;
            if count > limits.max_items {
                return Err(CborError::LimitExceeded);
            }
            if count.saturating_mul(2) > remaining {
                return Err(CborError::Truncated);
            }
            let mut map = Vec::with_capacity(count);
            for _ in 0..count {
                let k = decode_one(input, pos, depth + 1, items, limits)?;
                let v = decode_one(input, pos, depth + 1, items, limits)?;
                map.push((k, v));
            }
            Ok(CborValue::Map(map))
        }
        6 => {
            let inner = decode_one(input, pos, depth + 1, items, limits)?;
            Ok(CborValue::Tag(arg, Box::new(inner)))
        }
        _ => Err(CborError::Malformed),
    }
}

fn decode_arg(input: &[u8], pos: &mut usize, ai: u8) -> Result<u64, CborError> {
    match ai {
        0..=23 => Ok(u64::from(ai)),
        24 => {
            let &b = input.get(*pos).ok_or(CborError::Truncated)?;
            *pos += 1;
            Ok(u64::from(b))
        }
        25 => {
            let s = input.get(*pos..*pos + 2).ok_or(CborError::Truncated)?;
            *pos += 2;
            Ok(u64::from(u16::from_be_bytes([s[0], s[1]])))
        }
        26 => {
            let s = input.get(*pos..*pos + 4).ok_or(CborError::Truncated)?;
            *pos += 4;
            Ok(u64::from(u32::from_be_bytes([s[0], s[1], s[2], s[3]])))
        }
        27 => {
            let s = input.get(*pos..*pos + 8).ok_or(CborError::Truncated)?;
            *pos += 8;
            Ok(u64::from_be_bytes([
                s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
            ]))
        }
        _ => Err(CborError::Malformed),
    }
}

fn decode_major_7(input: &[u8], pos: &mut usize, ai: u8) -> Result<CborValue, CborError> {
    match ai {
        20 => Ok(CborValue::Bool(false)),
        21 => Ok(CborValue::Bool(true)),
        22 => Ok(CborValue::Null),
        23 => Ok(CborValue::Undefined),
        0..=19 => Ok(CborValue::Simple(ai)),
        24 => {
            let &s = input.get(*pos).ok_or(CborError::Truncated)?;
            *pos += 1;
            if s < 32 {
                return Err(CborError::Malformed);
            }
            Ok(CborValue::Simple(s))
        }
        25 => {
            let s = input.get(*pos..*pos + 2).ok_or(CborError::Truncated)?;
            *pos += 2;
            Ok(CborValue::Float(f16_to_f64(u16::from_be_bytes([s[0], s[1]]))))
        }
        26 => {
            let s = input.get(*pos..*pos + 4).ok_or(CborError::Truncated)?;
            *pos += 4;
            Ok(CborValue::Float(f64::from(f32::from_bits(
                u32::from_be_bytes([s[0], s[1], s[2], s[3]]),
            ))))
        }
        27 => {
            let s = input.get(*pos..*pos + 8).ok_or(CborError::Truncated)?;
            *pos += 8;
            Ok(CborValue::Float(f64::from_bits(u64::from_be_bytes([
                s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
            ]))))
        }
        _ => Err(CborError::Malformed),
    }
}
