//! Pure `#![no_std]` + `alloc` Protobuf wire-format encoder and bounded reader.
//!
//! Enforces strict 1..=10-byte varint decoding (rejecting 10th byte `> 1`),
//! field number bounds (`1..=536_870_911`), wire type validation (`0..=5`),
//! `ZigZag` signed integer coding, packed repeated fields, recursion depth caps,
//! and wire-order [`UnknownFields`] retention.

use alloc::vec::Vec;
use core::fmt;

#[path = "proto_reader.rs"]
mod reader;
pub use reader::{ProtoReader, fuzz_parse_proto_wire};

/// Maximum valid Protobuf field number (`2^29 - 1`).
pub const MAX_PROTO_FIELD_NUMBER: u32 = 536_870_911;

/// Protobuf wire type (`0..=5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProtoWireType {
    /// Varint (`int32`, `int64`, `uint32`, `uint64`, `sint32`, `sint64`, `bool`, `enum`).
    Varint = 0,
    /// Fixed 64-bit little-endian (`fixed64`, `sfixed64`, `double`).
    Fixed64 = 1,
    /// Length-delimited (`string`, `bytes`, embedded messages, packed repeated).
    LengthDelimited = 2,
    /// Legacy start-group marker (`3`).
    StartGroup = 3,
    /// Legacy end-group marker (`4`).
    EndGroup = 4,
    /// Fixed 32-bit little-endian (`fixed32`, `sfixed32`, `float`).
    Fixed32 = 5,
}

impl ProtoWireType {
    /// Converts a raw 3-bit wire type tag into [`ProtoWireType`].
    ///
    /// # Errors
    ///
    /// Returns [`ProtoWireError::InvalidWireType`] for tags `6` or `7`.
    pub const fn from_raw(raw: u8) -> Result<Self, ProtoWireError> {
        match raw {
            0 => Ok(Self::Varint),
            1 => Ok(Self::Fixed64),
            2 => Ok(Self::LengthDelimited),
            3 => Ok(Self::StartGroup),
            4 => Ok(Self::EndGroup),
            5 => Ok(Self::Fixed32),
            _ => Err(ProtoWireError::InvalidWireType),
        }
    }
}

/// Resource limits enforced by [`ProtoReader`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtoLimits {
    /// Maximum total message size in bytes.
    pub message_byte_cap: usize,
    /// Maximum embedded message / group nesting depth.
    pub nesting_cap: usize,
    /// Maximum field entries decoded per message.
    pub field_count_cap: usize,
    /// Maximum cumulative bytes retained in [`UnknownFields`].
    pub unknown_byte_cap: usize,
}

impl Default for ProtoLimits {
    fn default() -> Self {
        Self {
            message_byte_cap: 4 * 1024 * 1024,
            nesting_cap: 64,
            field_count_cap: 10_000,
            unknown_byte_cap: 64 * 1024,
        }
    }
}

/// Error returned by [`ProtoReader`] or [`ProtoWriter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProtoWireError {
    /// Input ended before completing a varint, fixed value, or length-delimited field.
    Truncated,
    /// Varint exceeded 10 bytes or carried invalid overflow bits in the 10th byte.
    VarintOverflow,
    /// Field number was `0`, exceeded `2^29 - 1`, or fell in reserved range `19000..=19999`.
    InvalidFieldNumber,
    /// Wire type was not in `0..=5`.
    InvalidWireType,
    /// Wire type did not match the expected field type.
    WireTypeMismatch,
    /// String field bytes were not valid UTF-8.
    InvalidUtf8,
    /// Unmatched `StartGroup` / `EndGroup` tag.
    UnmatchedGroup,
    /// Configured [`ProtoLimits`] were exceeded.
    LimitExceeded,
}

impl fmt::Display for ProtoWireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("truncated protobuf wire message"),
            Self::VarintOverflow => f.write_str("protobuf varint overflow"),
            Self::InvalidFieldNumber => f.write_str("invalid protobuf field number"),
            Self::InvalidWireType => f.write_str("invalid protobuf wire type"),
            Self::WireTypeMismatch => f.write_str("protobuf wire type mismatch"),
            Self::InvalidUtf8 => f.write_str("protobuf string is not valid UTF-8"),
            Self::UnmatchedGroup => f.write_str("unmatched protobuf group marker"),
            Self::LimitExceeded => f.write_str("protobuf resource limit exceeded"),
        }
    }
}

impl core::error::Error for ProtoWireError {}

/// ZigZag-encodes a signed 32-bit integer into `u32`.
#[must_use]
pub const fn zigzag_encode_i32(val: i32) -> u32 {
    u32::from_le_bytes(((val << 1) ^ (val >> 31)).to_le_bytes())
}

/// ZigZag-decodes a `u32` into `i32`.
#[must_use]
pub const fn zigzag_decode_i32(val: u32) -> i32 {
    let half = i32::from_le_bytes((val >> 1).to_le_bytes());
    let sign = -i32::from_le_bytes((val & 1).to_le_bytes());
    half ^ sign
}

/// ZigZag-encodes a signed 64-bit integer into `u64`.
#[must_use]
pub const fn zigzag_encode_i64(val: i64) -> u64 {
    u64::from_le_bytes(((val << 1) ^ (val >> 63)).to_le_bytes())
}

/// ZigZag-decodes a `u64` into `i64`.
#[must_use]
pub const fn zigzag_decode_i64(val: u64) -> i64 {
    let half = i64::from_le_bytes((val >> 1).to_le_bytes());
    let sign = -i64::from_le_bytes((val & 1).to_le_bytes());
    half ^ sign
}

/// Encodes `val` as a minimal unsigned LEB128 varint (1..=10 bytes).
pub fn encode_varint(mut val: u64, out: &mut Vec<u8>) {
    while val >= 0x80 {
        let low = u8::try_from(val & 0x7f).unwrap_or(0) | 0x80;
        out.push(low);
        val >>= 7;
    }
    out.push(u8::try_from(val).unwrap_or(0));
}

/// Decodes a 1..=10-byte Protobuf varint, rejecting 10th-byte values `> 1`.
///
/// # Errors
///
/// Returns [`ProtoWireError::Truncated`] or [`ProtoWireError::VarintOverflow`].
pub fn decode_varint(input: &[u8]) -> Result<(u64, usize), ProtoWireError> {
    let mut acc = 0_u64;
    for (idx, &byte) in input.iter().enumerate() {
        if idx == 9 {
            if byte > 1 {
                return Err(ProtoWireError::VarintOverflow);
            }
            acc |= u64::from(byte) << 63;
            return Ok((acc, 10));
        }
        let shift = u32::try_from(idx).unwrap_or(0) * 7;
        acc |= u64::from(byte & 0x7f) << shift;
        if (byte & 0x80) == 0 {
            return Ok((acc, idx + 1));
        }
    }
    Err(ProtoWireError::Truncated)
}

/// Preserved raw wire bytes for unrecognized fields, in original wire order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnknownFields {
    pub(super) raw: Vec<u8>,
}

impl UnknownFields {
    /// Creates an empty unknown-field buffer.
    #[must_use]
    pub const fn new() -> Self {
        Self { raw: Vec::new() }
    }

    /// Returns the raw concatenated wire bytes of retained unknown fields.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.raw
    }

    /// Returns `true` when no unknown fields were captured.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.raw.is_empty()
    }
}

/// Minimal Protobuf wire encoder.
#[derive(Debug, Clone, Default)]
pub struct ProtoWriter {
    buf: Vec<u8>,
}

impl ProtoWriter {
    /// Creates an empty wire writer.
    #[must_use]
    pub const fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// Returns the encoded wire bytes.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    /// Writes a field tag `(field_number << 3) | wire_type`.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoWireError::InvalidFieldNumber`] if `field_number` is invalid.
    pub fn write_tag(&mut self, field_number: u32, wire_type: ProtoWireType) -> Result<(), ProtoWireError> {
        validate_field_number(field_number)?;
        let raw_wt = match wire_type {
            ProtoWireType::Varint => 0_u64,
            ProtoWireType::Fixed64 => 1,
            ProtoWireType::LengthDelimited => 2,
            ProtoWireType::StartGroup => 3,
            ProtoWireType::EndGroup => 4,
            ProtoWireType::Fixed32 => 5,
        };
        let tag = (u64::from(field_number) << 3) | raw_wt;
        encode_varint(tag, &mut self.buf);
        Ok(())
    }

    /// Writes a varint field.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoWireError::InvalidFieldNumber`] if `field_number` is invalid.
    pub fn write_varint(&mut self, field_number: u32, val: u64) -> Result<(), ProtoWireError> {
        self.write_tag(field_number, ProtoWireType::Varint)?;
        encode_varint(val, &mut self.buf);
        Ok(())
    }

    /// Writes a ZigZag-encoded `sint64` field.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoWireError::InvalidFieldNumber`] if `field_number` is invalid.
    pub fn write_sint64(&mut self, field_number: u32, val: i64) -> Result<(), ProtoWireError> {
        self.write_varint(field_number, zigzag_encode_i64(val))
    }

    /// Writes a fixed 32-bit field.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoWireError::InvalidFieldNumber`] if `field_number` is invalid.
    pub fn write_fixed32(&mut self, field_number: u32, val: u32) -> Result<(), ProtoWireError> {
        self.write_tag(field_number, ProtoWireType::Fixed32)?;
        self.buf.extend_from_slice(&val.to_le_bytes());
        Ok(())
    }

    /// Writes a fixed 64-bit field.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoWireError::InvalidFieldNumber`] if `field_number` is invalid.
    pub fn write_fixed64(&mut self, field_number: u32, val: u64) -> Result<(), ProtoWireError> {
        self.write_tag(field_number, ProtoWireType::Fixed64)?;
        self.buf.extend_from_slice(&val.to_le_bytes());
        Ok(())
    }

    /// Writes a length-delimited byte slice.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoWireError::InvalidFieldNumber`] if `field_number` is invalid.
    pub fn write_bytes(&mut self, field_number: u32, data: &[u8]) -> Result<(), ProtoWireError> {
        self.write_tag(field_number, ProtoWireType::LengthDelimited)?;
        encode_varint(u64::try_from(data.len()).unwrap_or(u64::MAX), &mut self.buf);
        self.buf.extend_from_slice(data);
        Ok(())
    }

    /// Writes a length-delimited UTF-8 string.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoWireError::InvalidFieldNumber`] if `field_number` is invalid.
    pub fn write_string(&mut self, field_number: u32, text: &str) -> Result<(), ProtoWireError> {
        self.write_bytes(field_number, text.as_bytes())
    }

    /// Writes a packed repeated `uint64` field.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoWireError::InvalidFieldNumber`] if `field_number` is invalid.
    pub fn write_packed_varints(&mut self, field_number: u32, values: &[u64]) -> Result<(), ProtoWireError> {
        validate_field_number(field_number)?;
        if values.is_empty() {
            return Ok(());
        }
        let mut packed = Vec::with_capacity(values.len());
        for &v in values {
            encode_varint(v, &mut packed);
        }
        self.write_bytes(field_number, &packed)
    }

    /// Appends previously captured [`UnknownFields`] verbatim.
    pub fn write_unknown_fields(&mut self, unknown: &UnknownFields) {
        self.buf.extend_from_slice(unknown.as_bytes());
    }
}

pub(super) const fn validate_field_number(num: u32) -> Result<(), ProtoWireError> {
    if num == 0 || num > MAX_PROTO_FIELD_NUMBER || (num >= 19_000 && num <= 19_999) {
        return Err(ProtoWireError::InvalidFieldNumber);
    }
    Ok(())
}
