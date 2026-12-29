//! Native `MessagePack` codec decoupled from `JsonValue` (`#![no_std]` + `alloc`).
//!
//! Supports native `bin`, `ext`, `ext -1` Timestamp (32/64/96-bit with nanosecond
//! validation), O(1) anti-bomb container pre-checks, and incremental framing via
//! [`MsgPackFramer`].

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

#[path = "msgpack_encode.rs"]
mod encode;
pub use encode::encode_msgpack_native;

/// `MessagePack` `ext -1` timestamp (`seconds`, `nanos < 1_000_000_000`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MsgPackTimestamp {
    /// Signed seconds since Unix epoch.
    pub seconds: i64,
    /// Sub-second nanoseconds (`0..1_000_000_000`).
    pub nanos: u32,
}

impl MsgPackTimestamp {
    /// Creates a validated timestamp, rejecting `nanos >= 1_000_000_000`.
    ///
    /// # Errors
    ///
    /// Returns [`MsgPackError::InvalidTimestamp`] when `nanos >= 1_000_000_000`.
    pub const fn new(seconds: i64, nanos: u32) -> Result<Self, MsgPackError> {
        if nanos >= 1_000_000_000 {
            return Err(MsgPackError::InvalidTimestamp);
        }
        Ok(Self { seconds, nanos })
    }
}

/// Native `MessagePack` value model.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum MsgPackValue {
    /// `nil` (`0xc0`).
    Nil,
    /// Boolean (`0xc2`/`0xc3`).
    Bool(bool),
    /// Unsigned integer (`0..=u64::MAX`).
    Uint(u64),
    /// Signed integer (`i64::MIN..=-1` or signed values).
    Int(i64),
    /// IEEE 754 `f32`.
    F32(f32),
    /// IEEE 754 `f64`.
    F64(f64),
    /// UTF-8 string.
    Str(String),
    /// Native binary payload (`bin 8/16/32`).
    Bin(Vec<u8>),
    /// Array of `MessagePack` values.
    Array(Vec<Self>),
    /// Ordered key-value map.
    Map(Vec<(Self, Self)>),
    /// Arbitrary extension `(type_id, payload)`.
    Ext(i8, Vec<u8>),
    /// Validated `ext -1` timestamp.
    Timestamp(MsgPackTimestamp),
}

/// Resource limits enforced during native `MessagePack` decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MsgPackLimits {
    /// Maximum encoded input length in bytes.
    pub max_bytes: usize,
    /// Maximum container nesting depth.
    pub max_depth: usize,
    /// Maximum total decoded values.
    pub max_items: usize,
}

impl Default for MsgPackLimits {
    fn default() -> Self {
        Self {
            max_bytes: 1024 * 1024,
            max_depth: 64,
            max_items: 65_536,
        }
    }
}

/// Error returned by native `MessagePack` encoding or decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MsgPackError {
    /// Input ended before completing a value.
    Truncated,
    /// Extra bytes remained after a complete value.
    TrailingBytes,
    /// Reserved opcode `0xc1` or invalid framing.
    Malformed,
    /// String payload was not valid UTF-8.
    InvalidUtf8,
    /// `ext -1` timestamp had invalid length or `nanos >= 1_000_000_000`.
    InvalidTimestamp,
    /// Configured [`MsgPackLimits`] exceeded.
    LimitExceeded,
}

impl fmt::Display for MsgPackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("truncated MessagePack input"),
            Self::TrailingBytes => f.write_str("trailing bytes after MessagePack value"),
            Self::Malformed => f.write_str("malformed MessagePack byte stream"),
            Self::InvalidUtf8 => f.write_str("invalid UTF-8 in MessagePack string"),
            Self::InvalidTimestamp => f.write_str("invalid MessagePack timestamp"),
            Self::LimitExceeded => f.write_str("MessagePack resource limit exceeded"),
        }
    }
}

impl core::error::Error for MsgPackError {}

/// Decodes one complete [`MsgPackValue`] from `input` under `limits`.
///
/// # Errors
///
/// Returns [`MsgPackError`] on malformed bytes, trailing bytes, or exceeded limits.
pub fn decode_msgpack_native(input: &[u8], limits: MsgPackLimits) -> Result<MsgPackValue, MsgPackError> {
    if input.len() > limits.max_bytes {
        return Err(MsgPackError::LimitExceeded);
    }
    let mut pos = 0_usize;
    let mut items = 0_usize;
    let val = decode_one(input, &mut pos, 0, &mut items, limits)?;
    if pos != input.len() {
        return Err(MsgPackError::TrailingBytes);
    }
    Ok(val)
}

fn decode_one(
    input: &[u8],
    pos: &mut usize,
    depth: usize,
    items: &mut usize,
    limits: MsgPackLimits,
) -> Result<MsgPackValue, MsgPackError> {
    if depth > limits.max_depth || *items >= limits.max_items {
        return Err(MsgPackError::LimitExceeded);
    }
    *items += 1;
    let &tag = input.get(*pos).ok_or(MsgPackError::Truncated)?;
    *pos += 1;

    match tag {
        0x00..=0x7f => Ok(MsgPackValue::Uint(u64::from(tag))),
        0xe0..=0xff => Ok(MsgPackValue::Int(i64::from(i8::from_be_bytes([tag])))),
        0x80..=0x8f => decode_map(input, pos, usize::from(tag & 0x0f), depth, items, limits),
        0x90..=0x9f => decode_array(input, pos, usize::from(tag & 0x0f), depth, items, limits),
        0xa0..=0xbf => decode_str(input, pos, usize::from(tag & 0x1f), limits.max_bytes),
        0xc0 => Ok(MsgPackValue::Nil),
        0xc1 => Err(MsgPackError::Malformed),
        0xc2 => Ok(MsgPackValue::Bool(false)),
        0xc3 => Ok(MsgPackValue::Bool(true)),
        0xc4 => {
            let len = usize::from(read_u8(input, pos)?);
            decode_bin(input, pos, len, limits.max_bytes)
        }
        0xc5 => {
            let len = usize::from(read_u16(input, pos)?);
            decode_bin(input, pos, len, limits.max_bytes)
        }
        0xc6 => {
            let len = usize::try_from(read_u32(input, pos)?).map_err(|_e| MsgPackError::LimitExceeded)?;
            decode_bin(input, pos, len, limits.max_bytes)
        }
        0xc7 => {
            let len = usize::from(read_u8(input, pos)?);
            decode_ext(input, pos, len, limits.max_bytes)
        }
        0xc8 => {
            let len = usize::from(read_u16(input, pos)?);
            decode_ext(input, pos, len, limits.max_bytes)
        }
        0xc9 => {
            let len = usize::try_from(read_u32(input, pos)?).map_err(|_e| MsgPackError::LimitExceeded)?;
            decode_ext(input, pos, len, limits.max_bytes)
        }
        0xca => Ok(MsgPackValue::F32(f32::from_bits(read_u32(input, pos)?))),
        0xcb => Ok(MsgPackValue::F64(f64::from_bits(read_u64(input, pos)?))),
        0xcc => Ok(MsgPackValue::Uint(u64::from(read_u8(input, pos)?))),
        0xcd => Ok(MsgPackValue::Uint(u64::from(read_u16(input, pos)?))),
        0xce => Ok(MsgPackValue::Uint(u64::from(read_u32(input, pos)?))),
        0xcf => Ok(MsgPackValue::Uint(read_u64(input, pos)?)),
        0xd0 => Ok(MsgPackValue::Int(i64::from(i8::from_be_bytes([read_u8(input, pos)?])))),
        0xd1 => Ok(MsgPackValue::Int(i64::from(i16::from_be_bytes(read_u16(input, pos)?.to_be_bytes())))),
        0xd2 => Ok(MsgPackValue::Int(i64::from(i32::from_be_bytes(read_u32(input, pos)?.to_be_bytes())))),
        0xd3 => Ok(MsgPackValue::Int(i64::from_be_bytes(read_u64(input, pos)?.to_be_bytes()))),
        0xd4 => decode_ext(input, pos, 1, limits.max_bytes),
        0xd5 => decode_ext(input, pos, 2, limits.max_bytes),
        0xd6 => decode_ext(input, pos, 4, limits.max_bytes),
        0xd7 => decode_ext(input, pos, 8, limits.max_bytes),
        0xd8 => decode_ext(input, pos, 16, limits.max_bytes),
        0xd9 => {
            let len = usize::from(read_u8(input, pos)?);
            decode_str(input, pos, len, limits.max_bytes)
        }
        0xda => {
            let len = usize::from(read_u16(input, pos)?);
            decode_str(input, pos, len, limits.max_bytes)
        }
        0xdb => {
            let len = usize::try_from(read_u32(input, pos)?).map_err(|_e| MsgPackError::LimitExceeded)?;
            decode_str(input, pos, len, limits.max_bytes)
        }
        0xdc => {
            let count = usize::from(read_u16(input, pos)?);
            decode_array(input, pos, count, depth, items, limits)
        }
        0xdd => {
            let count = usize::try_from(read_u32(input, pos)?).map_err(|_e| MsgPackError::LimitExceeded)?;
            decode_array(input, pos, count, depth, items, limits)
        }
        0xde => {
            let count = usize::from(read_u16(input, pos)?);
            decode_map(input, pos, count, depth, items, limits)
        }
        0xdf => {
            let count = usize::try_from(read_u32(input, pos)?).map_err(|_e| MsgPackError::LimitExceeded)?;
            decode_map(input, pos, count, depth, items, limits)
        }
    }
}

fn decode_str(
    input: &[u8],
    pos: &mut usize,
    len: usize,
    max_bytes: usize,
) -> Result<MsgPackValue, MsgPackError> {
    if len > max_bytes {
        return Err(MsgPackError::LimitExceeded);
    }
    let end = pos.checked_add(len).ok_or(MsgPackError::LimitExceeded)?;
    let slice = input.get(*pos..end).ok_or(MsgPackError::Truncated)?;
    let text = core::str::from_utf8(slice).map_err(|_e| MsgPackError::InvalidUtf8)?;
    *pos = end;
    Ok(MsgPackValue::Str(String::from(text)))
}

fn decode_bin(
    input: &[u8],
    pos: &mut usize,
    len: usize,
    max_bytes: usize,
) -> Result<MsgPackValue, MsgPackError> {
    if len > max_bytes {
        return Err(MsgPackError::LimitExceeded);
    }
    let end = pos.checked_add(len).ok_or(MsgPackError::LimitExceeded)?;
    let slice = input.get(*pos..end).ok_or(MsgPackError::Truncated)?;
    *pos = end;
    Ok(MsgPackValue::Bin(slice.to_vec()))
}

fn decode_ext(
    input: &[u8],
    pos: &mut usize,
    len: usize,
    max_bytes: usize,
) -> Result<MsgPackValue, MsgPackError> {
    if len > max_bytes {
        return Err(MsgPackError::LimitExceeded);
    }
    let kind = i8::from_be_bytes([read_u8(input, pos)?]);
    let end = pos.checked_add(len).ok_or(MsgPackError::LimitExceeded)?;
    let slice = input.get(*pos..end).ok_or(MsgPackError::Truncated)?;
    *pos = end;
    if kind == -1 {
        let ts = match slice.len() {
            4 => {
                let secs = u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]);
                MsgPackTimestamp::new(i64::from(secs), 0)?
            }
            8 => {
                let packed = u64::from_be_bytes([
                    slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
                ]);
                let nanos = u32::try_from(packed >> 34).map_err(|_e| MsgPackError::InvalidTimestamp)?;
                let secs = i64::try_from(packed & 0x0003_ffff_ffff).unwrap_or(0);
                MsgPackTimestamp::new(secs, nanos)?
            }
            12 => {
                let nanos = u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]);
                let secs = i64::from_be_bytes([
                    slice[4], slice[5], slice[6], slice[7], slice[8], slice[9], slice[10], slice[11],
                ]);
                MsgPackTimestamp::new(secs, nanos)?
            }
            _ => return Err(MsgPackError::InvalidTimestamp),
        };
        return Ok(MsgPackValue::Timestamp(ts));
    }
    Ok(MsgPackValue::Ext(kind, slice.to_vec()))
}

fn decode_array(
    input: &[u8],
    pos: &mut usize,
    count: usize,
    depth: usize,
    items: &mut usize,
    limits: MsgPackLimits,
) -> Result<MsgPackValue, MsgPackError> {
    let remaining = input.len().saturating_sub(*pos);
    if count > limits.max_items {
        return Err(MsgPackError::LimitExceeded);
    }
    if count > remaining {
        return Err(MsgPackError::Truncated);
    }
    let mut arr = Vec::with_capacity(count);
    for _ in 0..count {
        arr.push(decode_one(input, pos, depth + 1, items, limits)?);
    }
    Ok(MsgPackValue::Array(arr))
}

fn decode_map(
    input: &[u8],
    pos: &mut usize,
    count: usize,
    depth: usize,
    items: &mut usize,
    limits: MsgPackLimits,
) -> Result<MsgPackValue, MsgPackError> {
    let remaining = input.len().saturating_sub(*pos);
    if count > limits.max_items {
        return Err(MsgPackError::LimitExceeded);
    }
    if count.saturating_mul(2) > remaining {
        return Err(MsgPackError::Truncated);
    }
    let mut map = Vec::with_capacity(count);
    for _ in 0..count {
        let k = decode_one(input, pos, depth + 1, items, limits)?;
        let v = decode_one(input, pos, depth + 1, items, limits)?;
        map.push((k, v));
    }
    Ok(MsgPackValue::Map(map))
}

fn read_u8(input: &[u8], pos: &mut usize) -> Result<u8, MsgPackError> {
    let &b = input.get(*pos).ok_or(MsgPackError::Truncated)?;
    *pos += 1;
    Ok(b)
}

fn read_u16(input: &[u8], pos: &mut usize) -> Result<u16, MsgPackError> {
    let s = input.get(*pos..*pos + 2).ok_or(MsgPackError::Truncated)?;
    *pos += 2;
    Ok(u16::from_be_bytes([s[0], s[1]]))
}

fn read_u32(input: &[u8], pos: &mut usize) -> Result<u32, MsgPackError> {
    let s = input.get(*pos..*pos + 4).ok_or(MsgPackError::Truncated)?;
    *pos += 4;
    Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64(input: &[u8], pos: &mut usize) -> Result<u64, MsgPackError> {
    let s = input.get(*pos..*pos + 8).ok_or(MsgPackError::Truncated)?;
    *pos += 8;
    Ok(u64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}

/// Incremental bounded `MessagePack` framer handling 1-byte chunk splits.
#[derive(Debug, Clone)]
pub struct MsgPackFramer {
    limits: MsgPackLimits,
    buf: Vec<u8>,
}

impl MsgPackFramer {
    /// Creates a new framer with `limits`.
    #[must_use]
    pub const fn new(limits: MsgPackLimits) -> Self {
        Self {
            limits,
            buf: Vec::new(),
        }
    }

    /// Appends wire bytes into the carry buffer.
    ///
    /// # Errors
    ///
    /// Returns [`MsgPackError::LimitExceeded`] when buffer exceeds `limits.max_bytes`.
    pub fn try_push(&mut self, chunk: &[u8]) -> Result<(), MsgPackError> {
        if self.buf.len().saturating_add(chunk.len()) > self.limits.max_bytes {
            return Err(MsgPackError::LimitExceeded);
        }
        self.buf.extend_from_slice(chunk);
        Ok(())
    }

    /// Decodes the next complete [`MsgPackValue`], or `Ok(None)` when more bytes are needed.
    ///
    /// # Errors
    ///
    /// Returns [`MsgPackError`] on malformed framing or exceeded limits.
    pub fn next_value(&mut self) -> Result<Option<MsgPackValue>, MsgPackError> {
        if self.buf.is_empty() {
            return Ok(None);
        }
        let mut pos = 0_usize;
        let mut items = 0_usize;
        match decode_one(&self.buf, &mut pos, 0, &mut items, self.limits) {
            Ok(val) => {
                let _ = self.buf.drain(..pos);
                Ok(Some(val))
            }
            Err(MsgPackError::Truncated) => Ok(None),
            Err(err) => Err(err),
        }
    }
}

/// Offline fuzz helper exercising the native `MessagePack` decoder.
pub fn fuzz_parse_msgpack_native(data: &[u8]) {
    let _ = decode_msgpack_native(data, MsgPackLimits::default());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_bin_timestamps_rejects_c1_bomb_and_frames_byte_by_byte() {
        let ts32 = MsgPackTimestamp::new(1_700_000_000, 0).expect("ts32");
        let ts64 = MsgPackTimestamp::new(1_700_000_000, 123_456_789).expect("ts64");
        let ts96 = MsgPackTimestamp::new(-500, 42).expect("ts96");
        let val = MsgPackValue::Array(alloc::vec![
            MsgPackValue::Bin(alloc::vec![0xde, 0xad, 0xbe, 0xef]),
            MsgPackValue::Timestamp(ts32),
            MsgPackValue::Timestamp(ts64),
            MsgPackValue::Timestamp(ts96),
            MsgPackValue::Ext(7, alloc::vec![1, 2, 3]),
        ]);
        let wire = encode_msgpack_native(&val).expect("encode");

        let mut framer = MsgPackFramer::new(MsgPackLimits::default());
        let mut got = None;
        for &b in &wire {
            framer.try_push(&[b]).expect("push");
            if let Some(v) = framer.next_value().expect("step") {
                got = Some(v);
            }
        }
        assert_eq!(got, Some(val));
        assert_eq!(decode_msgpack_native(&[0xc1], MsgPackLimits::default()), Err(MsgPackError::Malformed));
        assert_eq!(
            decode_msgpack_native(&[0xdd, 0xff, 0xff, 0xff, 0xff], MsgPackLimits::default()),
            Err(MsgPackError::LimitExceeded)
        );
        assert_eq!(MsgPackTimestamp::new(0, 1_000_000_000), Err(MsgPackError::InvalidTimestamp));
    }
}
