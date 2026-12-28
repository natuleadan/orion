//! Sovereign length-delimited status-details encoding for `grpc-status-details-bin`.

use std::string::String;
use std::vec::Vec;

use crate::status::GrpcStatus;

const TAG_CODE: u64 = 0x08;
const TAG_MESSAGE: u64 = 0x12;
const TAG_DETAIL: u64 = 0x1a;

/// Decoded status details with typed binary entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusDetails {
    /// Canonical numeric status code.
    pub code: i32,
    /// Human-readable diagnostic message.
    pub message: String,
    /// Opaque binary detail entries in declaration order.
    pub details: Vec<Vec<u8>>,
}

/// Encodes [`StatusDetails`] into a length-delimited wire payload.
///
/// # Errors
///
/// Returns [`GrpcStatus::ResourceExhausted`] when the output exceeds `max_bytes`, or
/// [`GrpcStatus::InvalidArgument`] when `code` is negative.
pub fn encode_status_details(details: &StatusDetails, max_bytes: usize) -> Result<Vec<u8>, GrpcStatus> {
    let code = u32::try_from(details.code).map_err(|_e| GrpcStatus::InvalidArgument)?;
    let mut out = Vec::new();
    write_tag(&mut out, TAG_CODE);
    write_varint(&mut out, u64::from(code));
    write_tag(&mut out, TAG_MESSAGE);
    write_varint(&mut out, u64_or_zero(details.message.len()));
    out.extend_from_slice(details.message.as_bytes());
    for detail in &details.details {
        write_tag(&mut out, TAG_DETAIL);
        write_varint(&mut out, u64_or_zero(detail.len()));
        out.extend_from_slice(detail);
    }
    if out.len() > max_bytes {
        return Err(GrpcStatus::ResourceExhausted);
    }
    Ok(out)
}

/// Decodes a status-details wire payload into [`StatusDetails`].
///
/// # Errors
///
/// Returns [`GrpcStatus::InvalidArgument`] on truncated input, invalid tags or
/// non-UTF-8 message bytes, and [`GrpcStatus::ResourceExhausted`] over `max_bytes`.
pub fn decode_status_details(bytes: &[u8], max_bytes: usize) -> Result<StatusDetails, GrpcStatus> {
    if bytes.len() > max_bytes {
        return Err(GrpcStatus::ResourceExhausted);
    }
    let mut out = StatusDetails {
        code: 0,
        message: String::new(),
        details: Vec::new(),
    };
    let mut pos = 0_usize;
    while pos < bytes.len() {
        let tag = read_varint(bytes, &mut pos)?;
        match tag {
            TAG_MESSAGE => {
                let len = read_len(bytes, &mut pos, max_bytes)?;
                let slice = take(bytes, &mut pos, len)?;
                let text = core::str::from_utf8(slice).map_err(|_e| GrpcStatus::InvalidArgument)?;
                out.message = String::from(text);
            }
            TAG_CODE => {
                let raw = read_varint(bytes, &mut pos)?;
                let code = u32::try_from(raw).map_err(|_e| GrpcStatus::InvalidArgument)?;
                out.code = i32::try_from(code).map_err(|_e| GrpcStatus::InvalidArgument)?;
            }
            TAG_DETAIL => {
                let len = read_len(bytes, &mut pos, max_bytes)?;
                let slice = take(bytes, &mut pos, len)?;
                out.details.push(slice.to_vec());
            }
            _ => skip_unknown_field(bytes, &mut pos, tag, max_bytes)?,
        }
    }
    Ok(out)
}

fn skip_unknown_field(
    bytes: &[u8],
    pos: &mut usize,
    tag: u64,
    max_bytes: usize,
) -> Result<(), GrpcStatus> {
    if tag >> 3 == 0 {
        return Err(GrpcStatus::InvalidArgument);
    }
    match tag & 0x07 {
        0 => {
            let _ = read_varint(bytes, pos)?;
            Ok(())
        }
        1 => {
            let _ = take(bytes, pos, 8)?;
            Ok(())
        }
        2 => {
            let len = read_len(bytes, pos, max_bytes)?;
            let _ = take(bytes, pos, len)?;
            Ok(())
        }
        5 => {
            let _ = take(bytes, pos, 4)?;
            Ok(())
        }
        _ => Err(GrpcStatus::InvalidArgument),
    }
}

fn write_tag(out: &mut Vec<u8>, tag: u64) {
    write_varint(out, tag);
}

fn write_varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        let byte = u8::try_from(value & 0x7f).unwrap_or(0);
        out.push(byte | 0x80);
        value >>= 7;
    }
    out.push(u8::try_from(value).unwrap_or(0));
}

fn read_varint(bytes: &[u8], pos: &mut usize) -> Result<u64, GrpcStatus> {
    let mut value = 0_u64;
    let mut shift = 0_u32;
    loop {
        let byte = *bytes.get(*pos).ok_or(GrpcStatus::InvalidArgument)?;
        *pos += 1;
        let part = u64::from(byte & 0x7f)
            .checked_shl(shift)
            .ok_or(GrpcStatus::InvalidArgument)?;
        value |= part;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
        shift = shift.checked_add(7).ok_or(GrpcStatus::InvalidArgument)?;
    }
}

fn read_len(bytes: &[u8], pos: &mut usize, max_bytes: usize) -> Result<usize, GrpcStatus> {
    let raw = read_varint(bytes, pos)?;
    let len = usize::try_from(raw).map_err(|_e| GrpcStatus::ResourceExhausted)?;
    if len > max_bytes {
        return Err(GrpcStatus::ResourceExhausted);
    }
    Ok(len)
}

fn take<'a>(bytes: &'a [u8], pos: &mut usize, len: usize) -> Result<&'a [u8], GrpcStatus> {
    let end = pos.checked_add(len).ok_or(GrpcStatus::ResourceExhausted)?;
    let slice = bytes.get(*pos..end).ok_or(GrpcStatus::InvalidArgument)?;
    *pos = end;
    Ok(slice)
}

fn u64_or_zero(len: usize) -> u64 {
    u64::try_from(len).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::{decode_status_details, encode_status_details, GrpcStatus, StatusDetails};

    #[test]
    fn encodes_canonical_protobuf_wire_tags_for_code_and_message() {
        let details = StatusDetails {
            code: 3,
            message: String::from("bad"),
            details: Vec::new(),
        };
        let encoded = encode_status_details(&details, 1024).expect("canonical status encodes");
        assert_eq!(encoded, b"\x08\x03\x12\x03bad");
        let decoded = decode_status_details(&encoded, 1024).expect("canonical status decodes");
        assert_eq!(decoded, details);
    }

    #[test]
    fn skips_unknown_protobuf_fields_across_valid_wire_types() {
        let mut wire = Vec::new();
        // field 4, wire type 0 (varint = 150)
        wire.extend_from_slice(&[0x20, 0x96, 0x01]);
        // field 1, wire type 0 (code = 7 PermissionDenied)
        wire.extend_from_slice(&[0x08, 0x07]);
        // field 5, wire type 1 (64-bit fixed)
        wire.push(0x29);
        wire.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        // field 2, wire type 2 (message = "denied")
        wire.extend_from_slice(b"\x12\x06denied");
        // field 6, wire type 2 (length-delimited "hi")
        wire.extend_from_slice(b"\x32\x02hi");
        // field 7, wire type 5 (32-bit fixed)
        wire.push(0x3d);
        wire.extend_from_slice(&[9, 10, 11, 12]);

        let decoded = decode_status_details(&wire, 1024).expect("unknown fields skipped");
        assert_eq!(decoded.code, 7);
        assert_eq!(decoded.message, "denied");
    }

    #[test]
    fn rejects_zero_field_number_and_unsupported_wire_types() {
        // field 0, wire type 0
        assert_eq!(decode_status_details(&[0x00, 0x01], 64), Err(GrpcStatus::InvalidArgument));
        // field 4, wire types 3, 4, 6, 7
        for wire_type in [3_u8, 4, 6, 7] {
            let tag = (4_u8 << 3) | wire_type;
            assert_eq!(
                decode_status_details(&[tag, 0x00], 64),
                Err(GrpcStatus::InvalidArgument),
                "wire type {wire_type} must be rejected"
            );
        }
    }

    #[test]
    fn rejects_truncated_or_oversized_unknown_fields() {
        // truncated varint (continuation bit set)
        assert_eq!(decode_status_details(&[0x20, 0x80], 64), Err(GrpcStatus::InvalidArgument));
        // truncated 64-bit fixed (only 4 bytes)
        assert_eq!(decode_status_details(&[0x29, 1, 2, 3, 4], 64), Err(GrpcStatus::InvalidArgument));
        // truncated 32-bit fixed (only 2 bytes)
        assert_eq!(decode_status_details(&[0x3d, 1, 2], 64), Err(GrpcStatus::InvalidArgument));
        // truncated length-delimited (claims 5 bytes, only 2 present)
        assert_eq!(decode_status_details(&[0x32, 0x05, b'a', b'b'], 64), Err(GrpcStatus::InvalidArgument));
        // length-delimited unknown field exceeding max_bytes
        assert_eq!(decode_status_details(&[0x32, 0x10], 8), Err(GrpcStatus::ResourceExhausted));
    }
}
