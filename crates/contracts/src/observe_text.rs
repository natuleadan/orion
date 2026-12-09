//! Text helpers shared by trace context and tracestate parsing.
//!
//! Kept dependency-free and allocation-free so `observe` stays usable on
//! `no_std` targets with 64-bit atomics.

use super::TRACESTATE_MAX_VALUE_LEN;

/// Validates a W3C `tracestate` key without allocating.
pub(super) fn valid_tracestate_key(key: &str) -> bool {
    let bytes = key.as_bytes();
    if bytes.is_empty() || bytes.len() > TRACESTATE_MAX_VALUE_LEN {
        return false;
    }
    let first_ok = bytes[0].is_ascii_digit() || matches!(bytes[0], b'a'..=b'z' | b'*');
    if !first_ok {
        return false;
    }
    let mut tenant_at = None;
    for (index, &byte) in bytes.iter().enumerate().skip(1) {
        match byte {
            b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-' | b'*' | b'/' => {}
            b'@' if tenant_at.is_none() => tenant_at = Some(index),
            _ => return false,
        }
    }
    tenant_at.is_none_or(|at| at + 1 < bytes.len())
}

/// Validates a W3C `tracestate` value without allocating.
pub(super) fn valid_tracestate_value(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= TRACESTATE_MAX_VALUE_LEN
        && value
            .bytes()
            .all(|byte| (0x20..=0x7e).contains(&byte) && byte != b',' && byte != b'=')
}

/// Decodes one hexadecimal byte pair.
pub(super) fn hex_byte(high: u8, low: u8) -> Option<u8> {
    let h = hex_val(high)?;
    let l = hex_val(low)?;
    Some((h << 4) | l)
}

/// Decodes one hexadecimal nibble.
pub(super) fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}
