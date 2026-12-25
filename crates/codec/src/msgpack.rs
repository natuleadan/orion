//! `MessagePack` encoding and decoding over [`JsonValue`].
//!
//! Bin payloads decode to arrays of byte-valued integers (the JSON model
//! has no byte-string type). Extension types are rejected.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::error::CodecError;
use crate::json::JsonValue;


/// Encodes `value` as one `MessagePack` object.
///
/// # Errors
///
/// Returns [`CodecError::NonFiniteNumber`] for non-finite floats and
/// [`CodecError::InvalidJson`] for raw numbers outside `i64`/`f64` range.
pub fn encode_msgpack(value: &JsonValue) -> Result<Vec<u8>, CodecError> {
    encode_msgpack_with_limits(value, &crate::depth_limits::DepthLimits::default())
}

/// Encodes one value under an explicit depth ceiling.
///
/// # Errors
///
/// Returns [`CodecError`] on non-finite floats or past the depth ceiling.
pub fn encode_msgpack_with_limits(value: &JsonValue, limits: &crate::depth_limits::DepthLimits) -> Result<Vec<u8>, CodecError> {
    let mut out = Vec::new();
    encode_into(value, &mut out, 0, *limits)?;
    Ok(out)
}

fn encode_u64(out: &mut Vec<u8>, value: u64) {
    if value <= 0x7f {
        out.push(u8::try_from(value).unwrap_or(0));
    } else if let Ok(v) = u8::try_from(value) {
        out.push(0xcc);
        out.push(v);
    } else if let Ok(v) = u16::try_from(value) {
        out.push(0xcd);
        out.extend_from_slice(&v.to_be_bytes());
    } else if let Ok(v) = u32::try_from(value) {
        out.push(0xce);
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        out.push(0xcf);
        out.extend_from_slice(&value.to_be_bytes());
    }
}

fn encode_i64(out: &mut Vec<u8>, value: i64) {
    if value >= 0 {
        encode_u64(out, u64::try_from(value).unwrap_or_default());
    } else if value >= -32 {
        out.push(u8::try_from(value & 0xff).unwrap_or(0));
    } else if value >= i64::from(i8::MIN) {
        out.push(0xd0);
        out.extend_from_slice(&i8::try_from(value).unwrap_or_default().to_be_bytes());
    } else if value >= i64::from(i16::MIN) {
        out.push(0xd1);
        out.extend_from_slice(&i16::try_from(value).unwrap_or_default().to_be_bytes());
    } else if value >= i64::from(i32::MIN) {
        out.push(0xd2);
        out.extend_from_slice(&i32::try_from(value).unwrap_or_default().to_be_bytes());
    } else {
        out.push(0xd3);
        out.extend_from_slice(&value.to_be_bytes());
    }
}

fn encode_str_header(out: &mut Vec<u8>, len: usize) -> Result<(), CodecError> {
    let len = u64::try_from(len).unwrap_or(u64::MAX);
    if len < 32 {
        out.push(0xa0 | u8::try_from(len).unwrap_or(0));
    } else if let Ok(v) = u8::try_from(len) {
        out.push(0xd9);
        out.push(v);
    } else if let Ok(v) = u16::try_from(len) {
        out.push(0xda);
        out.extend_from_slice(&v.to_be_bytes());
    } else if let Ok(v) = u32::try_from(len) {
        out.push(0xdb);
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        return Err(CodecError::SizeLimitExceeded);
    }
    Ok(())
}

fn encode_array_header(out: &mut Vec<u8>, len: usize) -> Result<(), CodecError> {
    let len = u64::try_from(len).unwrap_or(u64::MAX);
    if len < 16 {
        out.push(0x90 | u8::try_from(len).unwrap_or(0));
    } else if let Ok(v) = u16::try_from(len) {
        out.push(0xdc);
        out.extend_from_slice(&v.to_be_bytes());
    } else if let Ok(v) = u32::try_from(len) {
        out.push(0xdd);
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        return Err(CodecError::SizeLimitExceeded);
    }
    Ok(())
}

fn encode_map_header(out: &mut Vec<u8>, len: usize) -> Result<(), CodecError> {
    let len = u64::try_from(len).unwrap_or(u64::MAX);
    if len < 16 {
        out.push(0x80 | u8::try_from(len).unwrap_or(0));
    } else if let Ok(v) = u16::try_from(len) {
        out.push(0xde);
        out.extend_from_slice(&v.to_be_bytes());
    } else if let Ok(v) = u32::try_from(len) {
        out.push(0xdf);
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        return Err(CodecError::SizeLimitExceeded);
    }
    Ok(())
}

fn encode_into(value: &JsonValue, out: &mut Vec<u8>, depth: usize, limits: crate::depth_limits::DepthLimits) -> Result<(), CodecError> {
    if depth > limits.max_depth {
        return Err(CodecError::SizeLimitExceeded);
    }
    match value {
        JsonValue::Null => out.push(0xc0),
        JsonValue::Bool(false) => out.push(0xc2),
        JsonValue::Bool(true) => out.push(0xc3),
        JsonValue::Integer(n) => encode_i64(out, *n),
        JsonValue::RawNumber(text) => {
            if let Ok(n) = text.parse::<i64>() {
                encode_i64(out, n);
            } else if let Ok(n) = text.parse::<u64>() {
                encode_u64(out, n);
            } else if text.contains(['.', 'e', 'E'])
                && let Ok(f) = text.parse::<f64>()
                && f.is_finite()
            {
                return encode_into(&JsonValue::Float(f), out, depth + 1, limits);
            } else {
                return Err(CodecError::InvalidJson);
            }
        }
        JsonValue::Float(f) => {
            if !f.is_finite() {
                return Err(CodecError::NonFiniteNumber);
            }
            out.push(0xcb);
            out.extend_from_slice(&f.to_be_bytes());
        }
        JsonValue::String(text) => {
            encode_str_header(out, text.len())?;
            out.extend_from_slice(text.as_bytes());
        }
        JsonValue::Array(items) => {
            encode_array_header(out, items.len())?;
            for item in items {
                encode_into(item, out, depth + 1, limits)?;
            }
        }
        JsonValue::Object(map) => {
            encode_map_header(out, map.len())?;
            for (key, entry) in map {
                encode_str_header(out, key.len())?;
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

fn read_be_u16(cursor: &mut Cursor<'_>) -> Result<u16, CodecError> {
    let raw = read_exact(cursor, 2)?;
    Ok(u16::from_be_bytes([raw[0], raw[1]]))
}

fn read_be_u32(cursor: &mut Cursor<'_>) -> Result<u32, CodecError> {
    let raw = read_exact(cursor, 4)?;
    Ok(u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

fn read_be_u64(cursor: &mut Cursor<'_>) -> Result<u64, CodecError> {
    let raw = read_exact(cursor, 8)?;
    Ok(u64::from_be_bytes([raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7]]))
}

/// Decodes exactly one `MessagePack` object; trailing bytes are an error.
///
/// # Errors
///
/// Returns [`CodecError::InvalidJson`] for malformed input (including
/// extension types) and [`CodecError::NonFiniteNumber`] for non-finite floats.
pub fn decode_msgpack(bytes: &[u8]) -> Result<JsonValue, CodecError> {
    decode_msgpack_with_limits(bytes, &crate::depth_limits::DepthLimits::default())
}

/// Decodes one `MessagePack` value under an explicit depth ceiling.
///
/// # Errors
///
/// Returns [`CodecError`] on malformed input or past the depth ceiling.
pub fn decode_msgpack_with_limits(bytes: &[u8], limits: &crate::depth_limits::DepthLimits) -> Result<JsonValue, CodecError> {
    let mut cursor = Cursor { bytes, pos: 0, max_depth: limits.max_depth };
    let value = decode_value(&mut cursor, 0)?;
    if cursor.pos != bytes.len() {
        return Err(CodecError::InvalidJson);
    }
    Ok(value)
}

fn decode_len16(cursor: &mut Cursor<'_>) -> Result<usize, CodecError> {
    Ok(usize::from(read_be_u16(cursor)?))
}

fn decode_value(cursor: &mut Cursor<'_>, depth: usize) -> Result<JsonValue, CodecError> {
    if depth > cursor.max_depth {
        return Err(CodecError::SizeLimitExceeded);
    }
    let marker = cursor.byte()?;
    match marker {
        0x00..=0x7f => Ok(JsonValue::Integer(i64::from(marker))),
        0xe0..=0xff => Ok(JsonValue::Integer(i64::from(i8::from_be_bytes([marker])))),
        0x80..=0x8f => decode_map(cursor, usize::from(marker & 0x0f), depth),
        0x90..=0x9f => decode_array(cursor, usize::from(marker & 0x0f), depth),
        0xa0..=0xbf => decode_string(cursor, usize::from(marker & 0x1f), depth),
        0xc0 => Ok(JsonValue::Null),
        0xc2 => Ok(JsonValue::Bool(false)),
        0xc3 => Ok(JsonValue::Bool(true)),
        0xca => {
            let raw = read_exact(cursor, 4)?;
            let f = f64::from(f32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]));
            if !f.is_finite() {
                return Err(CodecError::NonFiniteNumber);
            }
            Ok(JsonValue::Float(f))
        }
        0xcb => {
            let f = f64::from_be_bytes(read_exact(cursor, 8)?.try_into().map_err(|_e| CodecError::InvalidJson)?);
            if !f.is_finite() {
                return Err(CodecError::NonFiniteNumber);
            }
            Ok(JsonValue::Float(f))
        }
        0xcc => Ok(JsonValue::Integer(i64::from(cursor.byte()?))),
        0xcd => Ok(JsonValue::Integer(i64::from(read_be_u16(cursor)?))),
        0xce => {
            let n = u64::from(read_be_u32(cursor)?);
            Ok(match i64::try_from(n) {
                Ok(v) => JsonValue::Integer(v),
                Err(_) => JsonValue::RawNumber(n.to_string()),
            })
        }
        0xcf => {
            let n = read_be_u64(cursor)?;
            Ok(match i64::try_from(n) {
                Ok(v) => JsonValue::Integer(v),
                Err(_) => JsonValue::RawNumber(n.to_string()),
            })
        }
        0xd0 => Ok(JsonValue::Integer(i64::from(i8::from_be_bytes([cursor.byte()?])))),
        0xd1 => Ok(JsonValue::Integer(i64::from(i16::from_be_bytes(read_exact(cursor, 2)?.try_into().map_err(|_e| CodecError::InvalidJson)?)))),
        0xd2 => Ok(JsonValue::Integer(i64::from(i32::from_be_bytes(read_exact(cursor, 4)?.try_into().map_err(|_e| CodecError::InvalidJson)?)))),
        0xd3 => Ok(JsonValue::Integer(i64::from_be_bytes(read_exact(cursor, 8)?.try_into().map_err(|_e| CodecError::InvalidJson)?))),
        0xc4..=0xc6 => decode_bin(cursor, marker, depth),
        0xd9 => {
            let len = usize::from(cursor.byte()?);
            decode_string(cursor, len, depth)
        }
        0xda => {
            let len = decode_len16(cursor)?;
            decode_string(cursor, len, depth)
        }
        0xdb => {
            let len = usize::try_from(read_be_u32(cursor)?).map_err(|_e| CodecError::SizeLimitExceeded)?;
            decode_string(cursor, len, depth)
        }
        0xdc => {
            let len = decode_len16(cursor)?;
            decode_array(cursor, len, depth)
        }
        0xdd => {
            let len = usize::try_from(read_be_u32(cursor)?).map_err(|_e| CodecError::SizeLimitExceeded)?;
            decode_array(cursor, len, depth)
        }
        0xde => {
            let len = decode_len16(cursor)?;
            decode_map(cursor, len, depth)
        }
        0xdf => {
            let len = usize::try_from(read_be_u32(cursor)?).map_err(|_e| CodecError::SizeLimitExceeded)?;
            decode_map(cursor, len, depth)
        }
        _ => Err(CodecError::InvalidJson),
    }
}

fn decode_bin(cursor: &mut Cursor<'_>, marker: u8, _depth: usize) -> Result<JsonValue, CodecError> {
    let len = match marker {
        0xc4 => usize::from(cursor.byte()?),
        0xc5 => decode_len16(cursor)?,
        _ => usize::try_from(read_be_u32(cursor)?).map_err(|_e| CodecError::SizeLimitExceeded)?,
    };
    let raw = read_exact(cursor, len)?;
    Ok(JsonValue::Array(
        raw.iter().map(|b| JsonValue::Integer(i64::from(*b))).collect(),
    ))
}

fn decode_string(cursor: &mut Cursor<'_>, len: usize, _depth: usize) -> Result<JsonValue, CodecError> {
    let raw = read_exact(cursor, len)?;
    let text = String::from_utf8(raw.to_vec()).map_err(|_e| CodecError::InvalidJson)?;
    Ok(JsonValue::String(text))
}

fn decode_array(cursor: &mut Cursor<'_>, len: usize, depth: usize) -> Result<JsonValue, CodecError> {
    let mut items = Vec::with_capacity(len.min(1024));
    for _ in 0..len {
        items.push(decode_value(cursor, depth + 1)?);
    }
    Ok(JsonValue::Array(items))
}

fn decode_map(cursor: &mut Cursor<'_>, len: usize, depth: usize) -> Result<JsonValue, CodecError> {
    let mut map = BTreeMap::new();
    for _ in 0..len {
        let key = decode_value(cursor, depth + 1)?;
        let value = decode_value(cursor, depth + 1)?;
        match key {
            JsonValue::String(text) => {
                if map.contains_key(&text) {
                    return Err(CodecError::InvalidJson);
                }
                map.insert(text, value);
            }
            _ => return Err(CodecError::InvalidJson),
        }
    }
    Ok(JsonValue::Object(map))
}

#[cfg(test)]
mod tests {
    use super::{decode_msgpack, encode_msgpack};
    use crate::json::JsonValue;
    use alloc::collections::BTreeMap;
    use alloc::string::String;
    use alloc::vec;

    fn roundtrip(value: &JsonValue) {
        let encoded = encode_msgpack(value).expect("encode");
        assert_eq!(decode_msgpack(&encoded).expect("decode"), *value);
    }

    #[test]
    fn scalars_and_containers_roundtrip() {
        roundtrip(&JsonValue::Null);
        roundtrip(&JsonValue::Bool(false));
        roundtrip(&JsonValue::Integer(0));
        roundtrip(&JsonValue::Integer(127));
        roundtrip(&JsonValue::Integer(128));
        roundtrip(&JsonValue::Integer(255));
        roundtrip(&JsonValue::Integer(65_535));
        roundtrip(&JsonValue::Integer(-1));
        roundtrip(&JsonValue::Integer(-32));
        roundtrip(&JsonValue::Integer(-33));
        roundtrip(&JsonValue::Integer(-1000));
        roundtrip(&JsonValue::Float(2.5));
        roundtrip(&JsonValue::String(String::from("msgpack")));
        roundtrip(&JsonValue::Array(vec![JsonValue::Integer(1), JsonValue::Null]));
        roundtrip(&JsonValue::Object(BTreeMap::from([(String::from("k"), JsonValue::Bool(true))])));
    }

    #[test]
    fn known_vectors_and_rejections() {
        // fixmap {"a": 1} == 81 a1 61 01
        assert_eq!(
            encode_msgpack(&JsonValue::Object(BTreeMap::from([(String::from("a"), JsonValue::Integer(1))]))).expect("enc"),
            vec![0x81, 0xa1, 0x61, 0x01]
        );
        // bin 0xc4 0x02 0x01 0x02 -> [1, 2]
        assert_eq!(
            decode_msgpack(&[0xc4, 0x02, 0x01, 0x02]).expect("bin"),
            JsonValue::Array(vec![JsonValue::Integer(1), JsonValue::Integer(2)])
        );
        assert!(decode_msgpack(&[0xc1]).is_err(), "0xc1 is never used");
        assert!(decode_msgpack(&[0xd4, 0x00, 0x00]).is_err(), "fixext rejected");
        assert!(decode_msgpack(&[0x92, 0x01]).is_err(), "truncated array rejected");
    }
}
