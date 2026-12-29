//! Canonical native `MessagePack` encoder (`#![no_std]` + `alloc`).

use alloc::vec::Vec;

use super::{MsgPackError, MsgPackTimestamp, MsgPackValue};

/// Encodes a [`MsgPackValue`] into canonical `MessagePack` bytes.
///
/// # Errors
///
/// Returns [`MsgPackError::InvalidTimestamp`] or [`MsgPackError::LimitExceeded`] if
/// a timestamp is invalid or a length exceeds `u32::MAX`.
pub fn encode_msgpack_native(value: &MsgPackValue) -> Result<Vec<u8>, MsgPackError> {
    let mut out = Vec::new();
    encode_val(value, &mut out)?;
    Ok(out)
}

fn encode_val(value: &MsgPackValue, out: &mut Vec<u8>) -> Result<(), MsgPackError> {
    match value {
        MsgPackValue::Nil => out.push(0xc0),
        MsgPackValue::Bool(false) => out.push(0xc2),
        MsgPackValue::Bool(true) => out.push(0xc3),
        MsgPackValue::Uint(v) => encode_uint(*v, out),
        MsgPackValue::Int(v) => {
            if let Ok(u) = u64::try_from(*v) {
                encode_uint(u, out);
            } else if *v >= -32 {
                out.push(v.to_le_bytes()[0]);
            } else if let Ok(v8) = i8::try_from(*v) {
                out.push(0xd0);
                out.push(v8.to_be_bytes()[0]);
            } else if let Ok(v16) = i16::try_from(*v) {
                out.push(0xd1);
                out.extend_from_slice(&v16.to_be_bytes());
            } else if let Ok(v32) = i32::try_from(*v) {
                out.push(0xd2);
                out.extend_from_slice(&v32.to_be_bytes());
            } else {
                out.push(0xd3);
                out.extend_from_slice(&v.to_be_bytes());
            }
        }
        MsgPackValue::F32(v) => {
            out.push(0xca);
            out.extend_from_slice(&v.to_be_bytes());
        }
        MsgPackValue::F64(v) => {
            out.push(0xcb);
            out.extend_from_slice(&v.to_be_bytes());
        }
        MsgPackValue::Str(s) => encode_str(s.as_bytes(), out)?,
        MsgPackValue::Bin(b) => encode_bin(b, out)?,
        MsgPackValue::Array(items) => {
            let len = u32::try_from(items.len()).map_err(|_e| MsgPackError::LimitExceeded)?;
            if len < 16 {
                out.push(0x90 | u8::try_from(len).unwrap_or(0));
            } else if let Ok(l16) = u16::try_from(len) {
                out.push(0xdc);
                out.extend_from_slice(&l16.to_be_bytes());
            } else {
                out.push(0xdd);
                out.extend_from_slice(&len.to_be_bytes());
            }
            for item in items {
                encode_val(item, out)?;
            }
        }
        MsgPackValue::Map(entries) => {
            let len = u32::try_from(entries.len()).map_err(|_e| MsgPackError::LimitExceeded)?;
            if len < 16 {
                out.push(0x80 | u8::try_from(len).unwrap_or(0));
            } else if let Ok(l16) = u16::try_from(len) {
                out.push(0xde);
                out.extend_from_slice(&l16.to_be_bytes());
            } else {
                out.push(0xdf);
                out.extend_from_slice(&len.to_be_bytes());
            }
            for (k, v) in entries {
                encode_val(k, out)?;
                encode_val(v, out)?;
            }
        }
        MsgPackValue::Ext(kind, data) => encode_ext(*kind, data, out)?,
        MsgPackValue::Timestamp(ts) => encode_timestamp(*ts, out)?,
    }
    Ok(())
}

fn encode_uint(v: u64, out: &mut Vec<u8>) {
    if v < 128 {
        out.push(u8::try_from(v).unwrap_or(0));
    } else if let Ok(v8) = u8::try_from(v) {
        out.push(0xcc);
        out.push(v8);
    } else if let Ok(v16) = u16::try_from(v) {
        out.push(0xcd);
        out.extend_from_slice(&v16.to_be_bytes());
    } else if let Ok(v32) = u32::try_from(v) {
        out.push(0xce);
        out.extend_from_slice(&v32.to_be_bytes());
    } else {
        out.push(0xcf);
        out.extend_from_slice(&v.to_be_bytes());
    }
}

fn encode_str(bytes: &[u8], out: &mut Vec<u8>) -> Result<(), MsgPackError> {
    let len = u32::try_from(bytes.len()).map_err(|_e| MsgPackError::LimitExceeded)?;
    if len < 32 {
        out.push(0xa0 | u8::try_from(len).unwrap_or(0));
    } else if let Ok(l8) = u8::try_from(len) {
        out.push(0xd9);
        out.push(l8);
    } else if let Ok(l16) = u16::try_from(len) {
        out.push(0xda);
        out.extend_from_slice(&l16.to_be_bytes());
    } else {
        out.push(0xdb);
        out.extend_from_slice(&len.to_be_bytes());
    }
    out.extend_from_slice(bytes);
    Ok(())
}

fn encode_bin(bytes: &[u8], out: &mut Vec<u8>) -> Result<(), MsgPackError> {
    let len = u32::try_from(bytes.len()).map_err(|_e| MsgPackError::LimitExceeded)?;
    if let Ok(l8) = u8::try_from(len) {
        out.push(0xc4);
        out.push(l8);
    } else if let Ok(l16) = u16::try_from(len) {
        out.push(0xc5);
        out.extend_from_slice(&l16.to_be_bytes());
    } else {
        out.push(0xc6);
        out.extend_from_slice(&len.to_be_bytes());
    }
    out.extend_from_slice(bytes);
    Ok(())
}

fn encode_ext(kind: i8, data: &[u8], out: &mut Vec<u8>) -> Result<(), MsgPackError> {
    let kind_b = kind.to_be_bytes()[0];
    match data.len() {
        1 => out.push(0xd4),
        2 => out.push(0xd5),
        4 => out.push(0xd6),
        8 => out.push(0xd7),
        16 => out.push(0xd8),
        len => {
            let l32 = u32::try_from(len).map_err(|_e| MsgPackError::LimitExceeded)?;
            if let Ok(l8) = u8::try_from(l32) {
                out.push(0xc7);
                out.push(l8);
            } else if let Ok(l16) = u16::try_from(l32) {
                out.push(0xc8);
                out.extend_from_slice(&l16.to_be_bytes());
            } else {
                out.push(0xc9);
                out.extend_from_slice(&l32.to_be_bytes());
            }
        }
    }
    out.push(kind_b);
    out.extend_from_slice(data);
    Ok(())
}

fn encode_timestamp(ts: MsgPackTimestamp, out: &mut Vec<u8>) -> Result<(), MsgPackError> {
    if ts.nanos >= 1_000_000_000 {
        return Err(MsgPackError::InvalidTimestamp);
    }
    if ts.seconds >= 0 && ts.seconds < (1_i64 << 34) {
        let secs = u64::try_from(ts.seconds).unwrap_or(0);
        if ts.nanos == 0 && let Ok(s32) = u32::try_from(secs) {
            return encode_ext(-1, &s32.to_be_bytes(), out);
        }
        let packed = (u64::from(ts.nanos) << 34) | secs;
        return encode_ext(-1, &packed.to_be_bytes(), out);
    }
    let mut payload = [0_u8; 12];
    payload[..4].copy_from_slice(&ts.nanos.to_be_bytes());
    payload[4..12].copy_from_slice(&ts.seconds.to_be_bytes());
    encode_ext(-1, &payload, out)
}
