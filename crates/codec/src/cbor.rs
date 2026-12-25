//! CBOR (RFC 8949) encoding and decoding over [`JsonValue`].
//!
//! Byte strings decode to arrays of byte-valued integers (the JSON model
//! has no byte-string type); indefinite lengths and tags are accepted on
//! decode. Non-finite floats are rejected, mirroring the JSON model.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::error::CodecError;
use crate::json::JsonValue;


fn head(out: &mut Vec<u8>, major: u8, arg: u64) {
    let base = major << 5;
    if arg < 24 {
        out.push(base | u8::try_from(arg).unwrap_or(0));
    } else if let Ok(v) = u8::try_from(arg) {
        out.push(base | 0x18);
        out.push(v);
    } else if let Ok(v) = u16::try_from(arg) {
        out.push(base | 0x19);
        out.extend_from_slice(&v.to_be_bytes());
    } else if let Ok(v) = u32::try_from(arg) {
        out.push(base | 0x1a);
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        out.push(base | 0x1b);
        out.extend_from_slice(&arg.to_be_bytes());
    }
}

/// Encodes `value` as one CBOR data item.
///
/// # Errors
///
/// Returns [`CodecError::NonFiniteNumber`] for non-finite floats and
/// [`CodecError::InvalidJson`] for raw numbers that fit neither `i64` nor `f64`.
pub fn encode_cbor(value: &JsonValue) -> Result<Vec<u8>, CodecError> {
    encode_cbor_with_limits(value, &crate::depth_limits::DepthLimits::default())
}

/// Encodes one value under an explicit depth ceiling.
///
/// # Errors
///
/// Returns [`CodecError`] on non-finite floats or past the depth ceiling.
pub fn encode_cbor_with_limits(value: &JsonValue, limits: &crate::depth_limits::DepthLimits) -> Result<Vec<u8>, CodecError> {
    let mut out = Vec::new();
    encode_into(value, &mut out, 0, *limits)?;
    Ok(out)
}

fn encode_into(value: &JsonValue, out: &mut Vec<u8>, depth: usize, limits: crate::depth_limits::DepthLimits) -> Result<(), CodecError> {
    if depth > limits.max_depth {
        return Err(CodecError::SizeLimitExceeded);
    }
    match value {
        JsonValue::Null => out.push(0xf6),
        JsonValue::Bool(true) => out.push(0xf5),
        JsonValue::Bool(false) => out.push(0xf4),
        JsonValue::Integer(n) => {
            if *n >= 0 {
                head(out, 0, u64::try_from(*n).unwrap_or_default());
            } else {
                head(out, 1, n.unsigned_abs() - 1);
            }
        }
        JsonValue::RawNumber(text) => {
            if let Ok(n) = text.parse::<i64>() {
                return encode_into(&JsonValue::Integer(n), out, depth + 1, limits);
            }
            if let Ok(n) = text.parse::<u64>() {
                head(out, 0, n);
                return Ok(());
            }
            if text.contains(['.', 'e', 'E'])
                && let Ok(f) = text.parse::<f64>()
                && f.is_finite()
            {
                return encode_into(&JsonValue::Float(f), out, depth + 1, limits);
            }
            // Bignum: tag 2 (or 3 for negatives) over the magnitude bytes.
            let negative = text.starts_with('-');
            let digits = text.trim_start_matches('-');
            if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
                let magnitude = decimal_to_bytes(digits);
                out.push(if negative { 0xc3 } else { 0xc2 });
                head(out, 2, u64::try_from(magnitude.len()).unwrap_or(u64::MAX));
                out.extend_from_slice(&magnitude);
                return Ok(());
            }
            return Err(CodecError::InvalidJson);
        }
        JsonValue::Float(f) => {
            if !f.is_finite() {
                return Err(CodecError::NonFiniteNumber);
            }
            out.push(0xfb);
            out.extend_from_slice(&f.to_be_bytes());
        }
        JsonValue::String(text) => {
            head(out, 3, u64::try_from(text.len()).unwrap_or(u64::MAX));
            out.extend_from_slice(text.as_bytes());
        }
        JsonValue::Array(items) => {
            head(out, 4, u64::try_from(items.len()).unwrap_or(u64::MAX));
            for item in items {
                encode_into(item, out, depth + 1, limits)?;
            }
        }
        JsonValue::Object(map) => {
            head(out, 5, u64::try_from(map.len()).unwrap_or(u64::MAX));
            for (key, entry) in map {
                head(out, 3, u64::try_from(key.len()).unwrap_or(u64::MAX));
                out.extend_from_slice(key.as_bytes());
                encode_into(entry, out, depth + 1, limits)?;
            }
        }
    }
    Ok(())
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
    max_depth: usize,
}

impl Cursor<'_> {
    fn byte(&mut self) -> Result<u8, CodecError> {
        let byte = *self.bytes.get(self.pos).ok_or(CodecError::InvalidJson)?;
        self.pos += 1;
        Ok(byte)
    }

}

fn read_exact<'a>(cursor: &mut Cursor<'a>, count: usize) -> Result<&'a [u8], CodecError> {
    let start = cursor.pos;
    let end = start.checked_add(count).ok_or(CodecError::SizeLimitExceeded)?;
    let slice = cursor.bytes.get(start..end).ok_or(CodecError::InvalidJson)?;
    cursor.pos = end;
    Ok(slice)
}

/// Decodes exactly one CBOR data item; trailing bytes are an error.
///
/// # Errors
///
/// Returns [`CodecError::InvalidJson`] for malformed CBOR and
/// [`CodecError::NonFiniteNumber`] for non-finite floats.
pub fn decode_cbor(bytes: &[u8]) -> Result<JsonValue, CodecError> {
    decode_cbor_with_limits(bytes, &crate::depth_limits::DepthLimits::default())
}

/// Decodes one CBOR value under an explicit depth ceiling.
///
/// # Errors
///
/// Returns [`CodecError`] on malformed input or past the depth ceiling.
pub fn decode_cbor_with_limits(bytes: &[u8], limits: &crate::depth_limits::DepthLimits) -> Result<JsonValue, CodecError> {
    let mut cursor = Cursor { bytes, pos: 0, max_depth: limits.max_depth };
    let value = decode_value(&mut cursor, 0)?.ok_or(CodecError::InvalidJson)?;
    if cursor.pos != bytes.len() {
        return Err(CodecError::InvalidJson);
    }
    Ok(value)
}

fn read_arg(cursor: &mut Cursor<'_>, ai: u8) -> Result<Option<u64>, CodecError> {
    Ok(match ai {
        0..=23 => Some(u64::from(ai)),
        24 => Some(u64::from(cursor.byte()?)),
        25 => {
            let raw = read_exact(cursor, 2)?;
            Some(u64::from(u16::from_be_bytes([raw[0], raw[1]])))
        }
        26 => {
            let raw = read_exact(cursor, 4)?;
            Some(u64::from(u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]])))
        }
        27 => {
            let raw = read_exact(cursor, 8)?;
            Some(u64::from_be_bytes([raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7]]))
        }
        31 => None,
        _ => return Err(CodecError::InvalidJson),
    })
}

fn scale_pow2(mut value: f64, mut exponent: i32) -> f64 {
    while exponent > 0 {
        value *= 2.0;
        exponent -= 1;
    }
    while exponent < 0 {
        value /= 2.0;
        exponent += 1;
    }
    value
}

fn half_to_f64(bits: u16) -> f64 {
    let sign = if bits & 0x8000 != 0 { -1.0 } else { 1.0 };
    let exponent = i32::from(u8::try_from((bits >> 10) & 0x1f).unwrap_or(0));
    let fraction = f64::from(bits & 0x3ff);
    sign * match exponent {
        0 => scale_pow2(fraction / 1024.0, -14),
        31 => {
            if fraction == 0.0 {
                f64::INFINITY
            } else {
                f64::NAN
            }
        }
        _ => scale_pow2(1.0 + fraction / 1024.0, exponent - 15),
    }
}

fn decode_bytes(cursor: &mut Cursor<'_>, arg: Option<u64>, depth: usize) -> Result<JsonValue, CodecError> {
    let mut bytes = Vec::new();
    match arg {
        Some(count) => {
            let count = usize::try_from(count).map_err(|_e| CodecError::SizeLimitExceeded)?;
            bytes.extend_from_slice(read_exact(cursor, count)?);
        }
        None => loop {
            let first = *cursor.bytes.get(cursor.pos).ok_or(CodecError::InvalidJson)?;
            if first == 0xff {
                cursor.pos += 1;
                break;
            }
            if first >> 5 != 2 || first & 0x1f == 31 {
                return Err(CodecError::InvalidJson);
            }
            match decode_value(cursor, depth + 1)? {
                Some(JsonValue::Array(parts)) => {
                    for part in parts {
                        match part {
                            JsonValue::Integer(b) => bytes.push(u8::try_from(b).map_err(|_e| CodecError::InvalidJson)?),
                            _ => return Err(CodecError::InvalidJson),
                        }
                    }
                }
                _ => return Err(CodecError::InvalidJson),
            }
        },
    }
    Ok(JsonValue::Array(
        bytes.into_iter().map(|b| JsonValue::Integer(i64::from(b))).collect(),
    ))
}

fn decode_string(cursor: &mut Cursor<'_>, arg: Option<u64>, depth: usize) -> Result<JsonValue, CodecError> {
    let text = if let Some(count) = arg {
        let count = usize::try_from(count).map_err(|_e| CodecError::SizeLimitExceeded)?;
        let raw = read_exact(cursor, count)?;
        String::from_utf8(raw.to_vec()).map_err(|_e| CodecError::InvalidJson)?
    } else {
        let mut text = String::new();
        loop {
            let first = *cursor.bytes.get(cursor.pos).ok_or(CodecError::InvalidJson)?;
            if first == 0xff {
                cursor.pos += 1;
                break;
            }
            if first >> 5 != 3 || first & 0x1f == 31 {
                return Err(CodecError::InvalidJson);
            }
            match decode_value(cursor, depth + 1)? {
                Some(JsonValue::String(chunk)) => text.push_str(&chunk),
                _ => return Err(CodecError::InvalidJson),
            }
        }
        text
    };
    Ok(JsonValue::String(text))
}

fn decode_array(cursor: &mut Cursor<'_>, arg: Option<u64>, depth: usize) -> Result<JsonValue, CodecError> {
    let mut items = Vec::new();
    match arg {
        Some(count) => {
            let count = usize::try_from(count).map_err(|_e| CodecError::SizeLimitExceeded)?;
            for _ in 0..count {
                items.push(decode_value(cursor, depth + 1)?.ok_or(CodecError::InvalidJson)?);
            }
        }
        None => loop {
            match decode_value(cursor, depth + 1)? {
                None => break,
                Some(item) => items.push(item),
            }
        },
    }
    Ok(JsonValue::Array(items))
}

fn decode_map(cursor: &mut Cursor<'_>, arg: Option<u64>, depth: usize) -> Result<JsonValue, CodecError> {
    let mut map = BTreeMap::new();
    let mut insert_pair = |map: &mut BTreeMap<String, JsonValue>| -> Result<bool, CodecError> {
        match decode_value(cursor, depth + 1)? {
            None => Ok(false),
            Some(key) => {
                let value = decode_value(cursor, depth + 1)?.ok_or(CodecError::InvalidJson)?;
                match key {
                    JsonValue::String(text) => {
                        if map.contains_key(&text) {
                            return Err(CodecError::InvalidJson);
                        }
                        map.insert(text, value);
                        Ok(true)
                    }
                    _ => Err(CodecError::InvalidJson),
                }
            }
        }
    };
    match arg {
        Some(count) => {
            let count = usize::try_from(count).map_err(|_e| CodecError::SizeLimitExceeded)?;
            for _ in 0..count {
                if !insert_pair(&mut map)? {
                    return Err(CodecError::InvalidJson);
                }
            }
        }
        None => {
            while insert_pair(&mut map)? {}
        }
    }
    Ok(JsonValue::Object(map))
}

/// Decodes one item; `Ok(None)` signals the indefinite-length break byte.
fn decode_value(cursor: &mut Cursor<'_>, depth: usize) -> Result<Option<JsonValue>, CodecError> {
    if depth > cursor.max_depth {
        return Err(CodecError::SizeLimitExceeded);
    }
    let initial = cursor.byte()?;
    let major = initial >> 5;
    let ai = initial & 0x1f;
    if major == 7 {
        return decode_simple(cursor, ai);
    }
    let arg = read_arg(cursor, ai)?;
    Ok(Some(match major {
        0 => {
            let n = arg.ok_or(CodecError::InvalidJson)?;
            match i64::try_from(n) {
                Ok(v) => JsonValue::Integer(v),
                Err(_) => JsonValue::RawNumber(n.to_string()),
            }
        }
        1 => {
            let n = arg.ok_or(CodecError::InvalidJson)?;
            let value = -i128::from(n) - 1;
            match i64::try_from(value) {
                Ok(v) => JsonValue::Integer(v),
                Err(_) => JsonValue::RawNumber(value.to_string()),
            }
        }
        2 => decode_bytes(cursor, arg, depth)?,
        3 => decode_string(cursor, arg, depth)?,
        4 => decode_array(cursor, arg, depth)?,
        5 => decode_map(cursor, arg, depth)?,
        6 => {
            let tag = arg.ok_or(CodecError::InvalidJson)?;
            let inner = decode_value(cursor, depth + 1)?.ok_or(CodecError::InvalidJson)?;
            if tag == 2 || tag == 3 {
                let bytes = match &inner {
                    JsonValue::Array(parts) => {
                        let mut magnitude = Vec::with_capacity(parts.len());
                        for part in parts {
                            match part {
                                JsonValue::Integer(b) => magnitude.push(u8::try_from(*b).map_err(|_e| CodecError::InvalidJson)?),
                                _ => return Err(CodecError::InvalidJson),
                            }
                        }
                        magnitude
                    }
                    _ => return Err(CodecError::InvalidJson),
                };
                let sign = if tag == 3 { BignumSign::Negative } else { BignumSign::Positive };
                return Ok(Some(JsonValue::RawNumber(bignum_to_decimal(&bytes, sign))));
            }
            return Ok(Some(inner));
        }
        _ => return Err(CodecError::InvalidJson),
    }))
}

fn decode_simple(cursor: &mut Cursor<'_>, ai: u8) -> Result<Option<JsonValue>, CodecError> {
    Ok(Some(match ai {
        20 => JsonValue::Bool(false),
        21 => JsonValue::Bool(true),
        22 | 23 => JsonValue::Null,
        25 => {
            let raw = read_exact(cursor, 2)?;
            let f = half_to_f64(u16::from_be_bytes([raw[0], raw[1]]));
            if !f.is_finite() {
                return Err(CodecError::NonFiniteNumber);
            }
            JsonValue::Float(f)
        }
        26 => {
            let raw = read_exact(cursor, 4)?;
            let f = f64::from(f32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]));
            if !f.is_finite() {
                return Err(CodecError::NonFiniteNumber);
            }
            JsonValue::Float(f)
        }
        27 => {
            let raw = read_exact(cursor, 8)?;
            let f = f64::from_be_bytes([raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7]]);
            if !f.is_finite() {
                return Err(CodecError::NonFiniteNumber);
            }
            JsonValue::Float(f)
        }
        31 => return Ok(None),
        24 => {
            let _simple = cursor.byte()?;
            return Err(CodecError::InvalidJson);
        }
        _ => return Err(CodecError::InvalidJson),
    }))
}

#[cfg(test)]
mod tests {
    use super::{decode_cbor, encode_cbor};
    use crate::json::JsonValue;
    use alloc::collections::BTreeMap;
    use alloc::string::String;
    use alloc::vec;

    fn roundtrip(value: &JsonValue) {
        let encoded = encode_cbor(value).expect("encode");
        assert_eq!(decode_cbor(&encoded).expect("decode"), *value);
    }

    #[test]
    fn scalars_and_containers_roundtrip() {
        roundtrip(&JsonValue::Null);
        roundtrip(&JsonValue::Bool(true));
        roundtrip(&JsonValue::Integer(0));
        roundtrip(&JsonValue::Integer(23));
        roundtrip(&JsonValue::Integer(256));
        roundtrip(&JsonValue::Integer(-1));
        roundtrip(&JsonValue::Integer(-1000));
        roundtrip(&JsonValue::Float(1.5));
        roundtrip(&JsonValue::String(String::from("héllo")));
        roundtrip(&JsonValue::Array(vec![JsonValue::Integer(1), JsonValue::String(String::from("x"))]));
        roundtrip(&JsonValue::Object(BTreeMap::from([
            (String::from("a"), JsonValue::Integer(1)),
            (String::from("b"), JsonValue::Array(vec![JsonValue::Bool(false)])),
        ])));
    }

    #[test]
    fn known_vectors_and_byte_strings() {
        // {"a": 1} == a1 61 61 01
        assert_eq!(encode_cbor(&JsonValue::Object(BTreeMap::from([(String::from("a"), JsonValue::Integer(1))]))).expect("enc"), vec![0xa1, 0x61, 0x61, 0x01]);
        // byte string h'0102' decodes to [1, 2]
        assert_eq!(
            decode_cbor(&[0x42, 0x01, 0x02]).expect("bytes"),
            JsonValue::Array(vec![JsonValue::Integer(1), JsonValue::Integer(2)])
        );
        // indefinite array [1, 2]
        assert_eq!(
            decode_cbor(&[0x9f, 0x01, 0x02, 0xff]).expect("indefinite"),
            JsonValue::Array(vec![JsonValue::Integer(1), JsonValue::Integer(2)])
        );
        assert!(decode_cbor(&[0x01, 0x02]).is_err(), "trailing bytes rejected");
        assert!(decode_cbor(&[0x1c]).is_err(), "reserved additional info rejected");
        // tag 2 bignum 18446744073709551615 (2^64 - 1) as raw number
        let mut bignum = vec![0xc2, 0x48];
        bignum.extend_from_slice(&u64::MAX.to_be_bytes());
        assert_eq!(
            decode_cbor(&bignum).expect("bignum"),
            JsonValue::RawNumber(String::from("18446744073709551615"))
        );
        // tag 3 bignum -1 encodes magnitude 0 -> value -1
        assert_eq!(
            decode_cbor(&[0xc3, 0x41, 0x00]).expect("negative bignum"),
            JsonValue::RawNumber(String::from("-1"))
        );
        assert!(decode_cbor(&[0xa2, 0x61, 0x61, 0x01, 0x61, 0x61, 0x02]).is_err(), "duplicate map keys rejected");
        assert!(decode_cbor(&[0x5f, 0x81, 0x01, 0xff]).is_err(), "array chunk inside indefinite bytes rejected");
    }
}

#[path = "cbor_bignum.rs"]
mod bignum_impl;
use bignum_impl::{BignumSign, bignum_to_decimal, decimal_to_bytes};
