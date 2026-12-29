//! Bounded cursor reader and fuzz helper for Protobuf wire messages.

use alloc::string::String;
use alloc::vec::Vec;

use super::{
    ProtoLimits, ProtoWireError, ProtoWireType, ProtoWriter, UnknownFields, decode_varint,
    validate_field_number,
};

/// Bounded cursor reader for Protobuf wire messages.
#[derive(Debug, Clone)]
pub struct ProtoReader<'a> {
    input: &'a [u8],
    pos: usize,
    limits: ProtoLimits,
    depth: usize,
    fields_seen: usize,
}

impl<'a> ProtoReader<'a> {
    /// Creates a bounded reader over `input`.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoWireError::LimitExceeded`] if `input.len() > limits.message_byte_cap`.
    pub fn new(input: &'a [u8], limits: ProtoLimits) -> Result<Self, ProtoWireError> {
        if input.len() > limits.message_byte_cap {
            return Err(ProtoWireError::LimitExceeded);
        }
        Ok(Self {
            input,
            pos: 0,
            limits,
            depth: 0,
            fields_seen: 0,
        })
    }

    /// Returns `true` when all bytes have been consumed.
    #[must_use]
    pub const fn is_eof(&self) -> bool {
        self.pos >= self.input.len()
    }

    /// Reads the next `(field_number, wire_type)` tag, or `Ok(None)` at EOF.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoWireError`] on invalid tag, wire type, or field count overflow.
    pub fn next_tag(&mut self) -> Result<Option<(u32, ProtoWireType)>, ProtoWireError> {
        if self.is_eof() {
            return Ok(None);
        }
        if self.fields_seen >= self.limits.field_count_cap {
            return Err(ProtoWireError::LimitExceeded);
        }
        let (tag, used) = decode_varint(&self.input[self.pos..])?;
        self.pos += used;
        let field_num = u32::try_from(tag >> 3).map_err(|_e| ProtoWireError::InvalidFieldNumber)?;
        validate_field_number(field_num)?;
        let wt = ProtoWireType::from_raw(u8::try_from(tag & 0x07).unwrap_or(7))?;
        self.fields_seen += 1;
        Ok(Some((field_num, wt)))
    }

    /// Reads a varint value.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoWireError::Truncated`] or [`ProtoWireError::VarintOverflow`].
    pub fn read_varint(&mut self) -> Result<u64, ProtoWireError> {
        let (val, used) = decode_varint(&self.input[self.pos..])?;
        self.pos += used;
        Ok(val)
    }

    /// Reads a fixed 32-bit little-endian value.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoWireError::Truncated`] if fewer than 4 bytes remain.
    pub fn read_fixed32(&mut self) -> Result<u32, ProtoWireError> {
        let slice = self.input.get(self.pos..self.pos + 4).ok_or(ProtoWireError::Truncated)?;
        self.pos += 4;
        Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }

    /// Reads a fixed 64-bit little-endian value.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoWireError::Truncated`] if fewer than 8 bytes remain.
    pub fn read_fixed64(&mut self) -> Result<u64, ProtoWireError> {
        let slice = self.input.get(self.pos..self.pos + 8).ok_or(ProtoWireError::Truncated)?;
        self.pos += 8;
        Ok(u64::from_le_bytes([
            slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
        ]))
    }

    /// Reads a length-delimited byte slice.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoWireError::Truncated`] if the declared length exceeds remaining bytes.
    pub fn read_bytes(&mut self) -> Result<&'a [u8], ProtoWireError> {
        let len_u64 = self.read_varint()?;
        let len = usize::try_from(len_u64).map_err(|_e| ProtoWireError::Truncated)?;
        let end = self.pos.checked_add(len).ok_or(ProtoWireError::Truncated)?;
        let slice = self.input.get(self.pos..end).ok_or(ProtoWireError::Truncated)?;
        self.pos = end;
        Ok(slice)
    }

    /// Reads a length-delimited UTF-8 string.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoWireError::Truncated`] or [`ProtoWireError::InvalidUtf8`].
    pub fn read_string(&mut self) -> Result<String, ProtoWireError> {
        let bytes = self.read_bytes()?;
        let text = core::str::from_utf8(bytes).map_err(|_e| ProtoWireError::InvalidUtf8)?;
        Ok(String::from(text))
    }

    /// Reads a packed repeated `uint64` field into a `Vec<u64>`.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoWireError`] on truncated or overflowing varints.
    pub fn read_packed_varints(&mut self) -> Result<Vec<u64>, ProtoWireError> {
        let bytes = self.read_bytes()?;
        let mut out = Vec::new();
        let mut cursor = 0_usize;
        while cursor < bytes.len() {
            if out.len() >= self.limits.field_count_cap {
                return Err(ProtoWireError::LimitExceeded);
            }
            let (val, used) = decode_varint(&bytes[cursor..])?;
            cursor += used;
            out.push(val);
        }
        Ok(out)
    }

    /// Creates a child [`ProtoReader`] for a length-delimited embedded submessage,
    /// enforcing [`ProtoLimits::nesting_cap`].
    ///
    /// # Errors
    ///
    /// Returns [`ProtoWireError::LimitExceeded`] when nesting exceeds `nesting_cap`.
    pub fn read_submessage(&mut self) -> Result<Self, ProtoWireError> {
        if self.depth >= self.limits.nesting_cap {
            return Err(ProtoWireError::LimitExceeded);
        }
        let slice = self.read_bytes()?;
        Ok(Self {
            input: slice,
            pos: 0,
            limits: self.limits,
            depth: self.depth + 1,
            fields_seen: 0,
        })
    }

    /// Skips a field payload according to `wire_type`, optionally appending the
    /// raw tag and payload into `unknown` under [`ProtoLimits::unknown_byte_cap`].
    ///
    /// # Errors
    ///
    /// Returns [`ProtoWireError`] on malformed wire framing or exceeded limits.
    pub fn skip_or_capture(
        &mut self,
        field_number: u32,
        wire_type: ProtoWireType,
        mut unknown: Option<&mut UnknownFields>,
    ) -> Result<(), ProtoWireError> {
        let payload_start = self.pos;
        match wire_type {
            ProtoWireType::Varint => {
                let _ = self.read_varint()?;
            }
            ProtoWireType::Fixed64 => {
                let _ = self.read_fixed64()?;
            }
            ProtoWireType::LengthDelimited => {
                let _ = self.read_bytes()?;
            }
            ProtoWireType::Fixed32 => {
                let _ = self.read_fixed32()?;
            }
            ProtoWireType::StartGroup => {
                if self.depth >= self.limits.nesting_cap {
                    return Err(ProtoWireError::LimitExceeded);
                }
                self.depth += 1;
                loop {
                    let Some((inner_num, inner_wt)) = self.next_tag()? else {
                        return Err(ProtoWireError::UnmatchedGroup);
                    };
                    if inner_wt == ProtoWireType::EndGroup {
                        if inner_num != field_number {
                            return Err(ProtoWireError::UnmatchedGroup);
                        }
                        self.depth -= 1;
                        break;
                    }
                    self.skip_or_capture(inner_num, inner_wt, None)?;
                }
            }
            ProtoWireType::EndGroup => return Err(ProtoWireError::UnmatchedGroup),
        }
        if let Some(ref mut sink) = unknown {
            let mut w = ProtoWriter::new();
            w.write_tag(field_number, wire_type)?;
            let tag_buf = w.into_bytes();
            let payload = &self.input[payload_start..self.pos];
            let next_len = sink
                .raw
                .len()
                .saturating_add(tag_buf.len())
                .saturating_add(payload.len());
            if next_len > self.limits.unknown_byte_cap {
                return Err(ProtoWireError::LimitExceeded);
            }
            sink.raw.extend_from_slice(&tag_buf);
            sink.raw.extend_from_slice(payload);
        }
        Ok(())
    }
}

/// Offline fuzz helper exercising the bounded Protobuf wire reader.
pub fn fuzz_parse_proto_wire(data: &[u8]) {
    if let Ok(mut reader) = ProtoReader::new(data, ProtoLimits::default()) {
        let mut unknown = UnknownFields::new();
        while let Ok(Some((num, wt))) = reader.next_tag() {
            if reader.skip_or_capture(num, wt, Some(&mut unknown)).is_err() {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto_wire::zigzag_decode_i64;

    #[test]
    fn round_trips_scalars_zigzag_packed_unknowns_and_rejects_varint_overflow() {
        let mut w = ProtoWriter::new();
        w.write_varint(1, 42).expect("f1");
        w.write_sint64(2, -123_456).expect("f2");
        w.write_string(3, "orion").expect("f3");
        w.write_packed_varints(4, &[1, 2, 300]).expect("f4");
        w.write_fixed32(5, 0xdead_beef).expect("f5");
        w.write_fixed64(6, 0x0102_0304_0506_0708).expect("f6");
        w.write_varint(99, 777).expect("unknown");
        let bytes = w.into_bytes();

        let mut r = ProtoReader::new(&bytes, ProtoLimits::default()).expect("reader");
        let mut unknown = UnknownFields::new();
        while let Some((num, wt)) = r.next_tag().expect("tag") {
            match num {
                1 => assert_eq!(r.read_varint().expect("v"), 42),
                2 => assert_eq!(zigzag_decode_i64(r.read_varint().expect("z")), -123_456),
                3 => assert_eq!(r.read_string().expect("s"), "orion"),
                4 => assert_eq!(r.read_packed_varints().expect("p"), alloc::vec![1, 2, 300]),
                5 => assert_eq!(r.read_fixed32().expect("f32"), 0xdead_beef),
                6 => assert_eq!(r.read_fixed64().expect("f64"), 0x0102_0304_0506_0708),
                other => r.skip_or_capture(other, wt, Some(&mut unknown)).expect("unk"),
            }
        }
        assert!(!unknown.is_empty());

        assert_eq!(
            decode_varint(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02]),
            Err(ProtoWireError::VarintOverflow)
        );
    }
}
