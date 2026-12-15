//! Text helpers shared by trace context and tracestate parsing.
//!
//! Kept dependency-free and allocation-free so `observe` stays usable on
//! `no_std` targets with 64-bit atomics.

use super::{BAGGAGE_MAX_KEY_LEN, BAGGAGE_MAX_VALUE_LEN, TRACESTATE_MAX_VALUE_LEN};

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

/// Validates a W3C `baggage` key (an RFC 9110 token) without allocating.
pub(super) fn valid_baggage_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= BAGGAGE_MAX_KEY_LEN
        && key.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^'
                        | b'_' | b'`' | b'|' | b'~'
                )
        })
}

/// Validates a W3C `baggage` value: visible ASCII except quote, comma,
/// semicolon, and backslash (percent-encoding stays allowed).
pub(super) fn valid_baggage_value(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= BAGGAGE_MAX_VALUE_LEN
        && value
            .bytes()
            .all(|byte| (0x21..=0x7e).contains(&byte) && !matches!(byte, b'"' | b',' | b';' | b'\\'))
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

/// Parses `version-trace_id-span_id-flags` into binary ids and the flags octet.
pub(super) fn parse_traceparent_parts(header: &str) -> Option<([u8; 16], [u8; 8], u8)> {
    let mut parts = header.split('-');
    let version = parts.next()?;
    let trace_hex = parts.next()?;
    let span_hex = parts.next()?;
    let flags_hex = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if version.len() != 2
        || trace_hex.len() != 32
        || span_hex.len() != 16
        || flags_hex.len() != 2
    {
        return None;
    }
    if version == "ff"
        || !trace_hex.bytes().all(|b| b.is_ascii_hexdigit())
        || !span_hex.bytes().all(|b| b.is_ascii_hexdigit())
        || !flags_hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    let mut trace_id = [0_u8; 16];
    for (i, chunk) in trace_hex.as_bytes().chunks(2).enumerate() {
        trace_id[i] = hex_byte(chunk[0], chunk[1])?;
    }
    let mut span_id = [0_u8; 8];
    for (i, chunk) in span_hex.as_bytes().chunks(2).enumerate() {
        span_id[i] = hex_byte(chunk[0], chunk[1])?;
    }
    if trace_id == [0_u8; 16] || span_id == [0_u8; 8] {
        return None;
    }
    let flags_bytes = flags_hex.as_bytes();
    let flags = hex_byte(flags_bytes[0], flags_bytes[1])?;
    Some((trace_id, span_id, flags))
}

/// Avalanche-mixes a seed so sequential counters avoid modulo clustering.
pub(super) const fn mix_u64(mut value: u64) -> u64 {
    value = value.wrapping_add(0x9e37_79b9_7f4a_7c15);
    value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}
