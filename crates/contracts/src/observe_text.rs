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

/// Decodes one lowercase hexadecimal byte pair (W3C Trace Context Level 2).
fn hex_byte_lower(high: u8, low: u8) -> Option<u8> {
    let h = hex_val_lower(high)?;
    let l = hex_val_lower(low)?;
    Some((h << 4) | l)
}

const fn hex_val_lower(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

/// Parses W3C Trace Context Level 2 `version-trace_id-span_id-flags[-extra]`.
///
/// Enforces strict lowercase hex, trims OWS (`SP`/`HTAB`), rejects `version == "ff"`,
/// requires exact 55 bytes for `version == "00"`, and allows trailing `-<extra>`
/// extensions for future versions `01..=fe`.
pub(super) fn parse_traceparent_parts(header: &str) -> Option<([u8; 16], [u8; 8], u8)> {
    let trimmed = header.trim_matches(|c| c == ' ' || c == '\t');
    let bytes = trimmed.as_bytes();
    if bytes.len() < 55 {
        return None;
    }
    if bytes[2] != b'-' || bytes[35] != b'-' || bytes[52] != b'-' {
        return None;
    }
    let version = hex_byte_lower(bytes[0], bytes[1])?;
    if version == 0xff {
        return None;
    }
    if version == 0x00 {
        if bytes.len() != 55 {
            return None;
        }
    } else if bytes.len() > 55 && (bytes[55] != b'-' || bytes.len() == 56) {
        return None;
    }

    let mut trace_id = [0_u8; 16];
    for (i, chunk) in bytes[3..35].as_chunks::<2>().0.iter().enumerate() {
        trace_id[i] = hex_byte_lower(chunk[0], chunk[1])?;
    }
    let mut span_id = [0_u8; 8];
    for (i, chunk) in bytes[36..52].as_chunks::<2>().0.iter().enumerate() {
        span_id[i] = hex_byte_lower(chunk[0], chunk[1])?;
    }
    if trace_id == [0_u8; 16] || span_id == [0_u8; 8] {
        return None;
    }
    let flags = hex_byte_lower(bytes[53], bytes[54])?;
    Some((trace_id, span_id, flags))
}

/// Avalanche-mixes a seed so sequential counters avoid modulo clustering.
pub(super) const fn mix_u64(mut value: u64) -> u64 {
    value = value.wrapping_add(0x9e37_79b9_7f4a_7c15);
    value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

#[cfg(test)]
mod tests {
    use super::parse_traceparent_parts;

    #[test]
    fn enforces_w3c_level2_traceparent_grammar() {
        let valid_v0 = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        assert!(parse_traceparent_parts(valid_v0).is_some());
        assert!(parse_traceparent_parts(&alloc::format!(" \t{valid_v0}\t ")).is_some());
        // Version 00 forbids trailing extensions.
        assert!(parse_traceparent_parts(&alloc::format!("{valid_v0}-extra")).is_none());
        // Future versions 01..=fe permit trailing `-<extra>`.
        assert!(
            parse_traceparent_parts("01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-03-ext")
                .is_some()
        );
        assert!(
            parse_traceparent_parts("fe-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-02-ext")
                .is_some()
        );
        // Version ff and uppercase hex are rejected.
        assert!(
            parse_traceparent_parts("ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
                .is_none()
        );
        assert!(
            parse_traceparent_parts("00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01")
                .is_none()
        );
    }
}
