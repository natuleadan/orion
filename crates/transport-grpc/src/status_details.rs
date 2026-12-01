//! Sovereign length-delimited status-details encoding for `grpc-status-details-bin`.

use std::string::String;
use std::vec::Vec;

use crate::status::GrpcStatus;

const TAG_CODE: u64 = 0x0a;
const TAG_MESSAGE: u64 = 0x10;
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
            _ => return Err(GrpcStatus::InvalidArgument),
        }
    }
    Ok(out)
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
