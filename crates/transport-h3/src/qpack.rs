//! RFC 9204 static-mode QPACK field-section codec and RFC 9114 header validation.

use orion_contracts::{DomainError, ErrorKind};

use crate::qpack_static::{find_static_exact, find_static_name, static_entry};

/// Encodes a header field section using RFC 9204 static-mode QPACK
/// (`Required Insert Count = 0`, `Delta Base = 0`, uncompressed literal strings).
///
/// # Errors
///
/// Returns [`DomainError`] if headers fail RFC 9114 validation.
pub fn encode_qpack_static(headers: &[(String, String)]) -> Result<Vec<u8>, DomainError> {
    validate_h3_headers(headers)?;
    let mut out = Vec::with_capacity(2 + headers.len() * 16);
    // Required Insert Count = 0, Sign = 0 + Delta Base = 0.
    out.push(0x00);
    out.push(0x00);

    for (name, value) in headers {
        if let Some(idx) = find_static_exact(name, value) {
            // Indexed Field Line (static): 1 1 T=1 | 6-bit prefix index
            encode_prefix_int(0b1100_0000, 6, idx, &mut out);
        } else if let Some(idx) = find_static_name(name) {
            // Literal Field Line With Name Reference (static): 0 1 N=0 T=1 | 4-bit prefix index
            encode_prefix_int(0b0101_0000, 4, idx, &mut out);
            encode_raw_string(0x00, 7, value.as_bytes(), &mut out);
        } else {
            // Literal Field Line With Literal Name: 0 0 1 N=0 H=0 | 3-bit prefix name len
            encode_raw_string(0b0010_0000, 3, name.as_bytes(), &mut out);
            encode_raw_string(0x00, 7, value.as_bytes(), &mut out);
        }
    }
    Ok(out)
}

/// Decodes an RFC 9204 static-mode QPACK field section while enforcing `max_field_section_size`
/// (with the RFC 9204 32-byte per-entry overhead) and RFC 9114 header validity.
///
/// # Errors
///
/// Returns [`DomainError`] with `ORION_H3_QPACK_431` if the decoded header section exceeds
/// `max_field_section_size`, or `ORION_H3_QPACK_DECODE` / `ORION_H3_INVALID_HEADER` on
/// malformed encodings, dynamic-table references, or forbidden HTTP/3 headers.
pub fn decode_qpack_static(
    block: &[u8],
    max_field_section_size: usize,
) -> Result<Vec<(String, String)>, DomainError> {
    if block.len() < 2 {
        return Err(decode_err("QPACK block missing 2-byte prefix"));
    }
    let (ric, used1) = decode_prefix_int(block, 8)?;
    let (delta_base, used2) = decode_prefix_int(&block[used1..], 7)?;
    if ric != 0 || delta_base != 0 {
        return Err(decode_err(
            "dynamic QPACK table references are not enabled in static mode",
        ));
    }

    let mut pos = used1 + used2;
    let mut headers = Vec::new();
    let mut total_size = 0_usize;

    while pos < block.len() {
        let first = block[pos];
        let (name, value) = if (first & 0x80) != 0 {
            // Indexed Field Line: 1 T [6-bit index]
            if (first & 0x40) == 0 {
                return Err(decode_err("dynamic indexed QPACK entry unsupported"));
            }
            let (idx, used) = decode_prefix_int(&block[pos..], 6)?;
            pos += used;
            let (n, v) = static_entry(idx).ok_or_else(|| decode_err("QPACK static index OOB"))?;
            (String::from(n), String::from(v))
        } else if (first & 0x40) != 0 {
            // Literal Field Line With Name Reference: 0 1 N T [4-bit index]
            if (first & 0x10) == 0 {
                return Err(decode_err("dynamic name-ref QPACK entry unsupported"));
            }
            let (idx, used_idx) = decode_prefix_int(&block[pos..], 4)?;
            pos += used_idx;
            let (n, _) = static_entry(idx).ok_or_else(|| decode_err("QPACK static index OOB"))?;
            let (val, used_val) = decode_raw_string(&block[pos..], 7)?;
            pos += used_val;
            (String::from(n), val)
        } else if (first & 0x20) != 0 {
            // Literal Field Line With Literal Name: 0 0 1 N H [3-bit name len]
            let (n, used_n) = decode_raw_string(&block[pos..], 3)?;
            pos += used_n;
            let (v, used_v) = decode_raw_string(&block[pos..], 7)?;
            pos += used_v;
            (n, v)
        } else {
            return Err(decode_err("unsupported post-base QPACK representation"));
        };

        total_size = total_size
            .saturating_add(name.len())
            .saturating_add(value.len())
            .saturating_add(32);
        if total_size > max_field_section_size {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "ORION_H3_QPACK_431",
                "QPACK header section exceeds limit (431)",
            ));
        }
        headers.push((name, value));
    }

    validate_h3_headers(&headers)?;
    Ok(headers)
}

/// Validates HTTP/3 header names and values against RFC 9114 §4.2 rules.
///
/// Rejects uppercase header names, `:status: 101`, and HTTP/1.1 connection-specific
/// headers (`connection`, `keep-alive`, `proxy-connection`, `transfer-encoding`,
/// `upgrade`, and `te` with any value other than `trailers`).
///
/// # Errors
///
/// Returns [`DomainError`] (`ORION_H3_INVALID_HEADER` or `ORION_H3_STATUS_101`).
pub fn validate_h3_headers(headers: &[(String, String)]) -> Result<(), DomainError> {
    let mut saw_regular = false;
    for (name, value) in headers {
        if name.is_empty() || name.bytes().any(|b| b.is_ascii_uppercase()) {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "ORION_H3_INVALID_HEADER",
                "HTTP/3 header name must be non-empty lowercase",
            ));
        }
        if value
            .bytes()
            .any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
        {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "ORION_H3_INVALID_HEADER",
                "HTTP/3 header value contains control character",
            ));
        }
        if name.starts_with(':') {
            if saw_regular {
                return Err(DomainError::new(
                    ErrorKind::InvalidInput,
                    "ORION_H3_INVALID_HEADER",
                    "HTTP/3 pseudo-header must precede regular headers",
                ));
            }
        } else {
            saw_regular = true;
        }
        if name == ":status" && value == "101" {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "ORION_H3_STATUS_101",
                "status 101 Switching Protocols is forbidden in HTTP/3",
            ));
        }
        if matches!(
            name.as_str(),
            "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade"
        ) {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "ORION_H3_INVALID_HEADER",
                "connection-specific header is forbidden in HTTP/3",
            ));
        }
        if name == "te" && value != "trailers" {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "ORION_H3_INVALID_HEADER",
                "HTTP/3 rejects any te header value other than trailers",
            ));
        }
    }
    Ok(())
}

fn encode_prefix_int(prefix_mask: u8, prefix_bits: u8, value: usize, out: &mut Vec<u8>) {
    let max_prefix = (1_usize << prefix_bits) - 1;
    if value < max_prefix {
        out.push(prefix_mask | u8::try_from(value).unwrap_or(0));
        return;
    }
    out.push(prefix_mask | u8::try_from(max_prefix).unwrap_or(0));
    let mut rem = value - max_prefix;
    while rem >= 128 {
        out.push(u8::try_from((rem & 0x7f) | 0x80).unwrap_or(0));
        rem >>= 7;
    }
    out.push(u8::try_from(rem).unwrap_or(0));
}

fn decode_prefix_int(input: &[u8], prefix_bits: u8) -> Result<(usize, usize), DomainError> {
    let Some(&first) = input.first() else {
        return Err(decode_err("truncated QPACK integer"));
    };
    let max_prefix = (1_usize << prefix_bits) - 1;
    let initial = usize::from(first) & max_prefix;
    if initial < max_prefix {
        return Ok((initial, 1));
    }
    let mut val = max_prefix;
    let mut shift = 0_u32;
    let mut idx = 1_usize;
    loop {
        let Some(&b) = input.get(idx) else {
            return Err(decode_err("truncated QPACK multi-byte integer"));
        };
        idx += 1;
        let part = usize::from(b & 0x7f)
            .checked_shl(shift)
            .ok_or_else(|| decode_err("QPACK integer overflow"))?;
        val = val
            .checked_add(part)
            .ok_or_else(|| decode_err("QPACK integer overflow"))?;
        if (b & 0x80) == 0 {
            return Ok((val, idx));
        }
        shift = shift
            .checked_add(7)
            .filter(|&s| s < usize::BITS)
            .ok_or_else(|| decode_err("QPACK integer shift overflow"))?;
    }
}

fn encode_raw_string(prefix_mask: u8, prefix_bits: u8, bytes: &[u8], out: &mut Vec<u8>) {
    encode_prefix_int(prefix_mask, prefix_bits, bytes.len(), out);
    out.extend_from_slice(bytes);
}

fn decode_raw_string(input: &[u8], prefix_bits: u8) -> Result<(String, usize), DomainError> {
    let Some(&first) = input.first() else {
        return Err(decode_err("truncated QPACK string"));
    };
    let huffman_mask = 1_u8 << prefix_bits;
    if (first & huffman_mask) != 0 {
        return Err(decode_err("Huffman-coded QPACK string unsupported in static mode"));
    }
    let (len, used) = decode_prefix_int(input, prefix_bits)?;
    let end = used
        .checked_add(len)
        .ok_or_else(|| decode_err("QPACK string length overflow"))?;
    let slice = input
        .get(used..end)
        .ok_or_else(|| decode_err("truncated QPACK string payload"))?;
    let text = core::str::from_utf8(slice)
        .map_err(|_e| decode_err("non-UTF-8 QPACK header string"))?;
    Ok((String::from(text), end))
}

fn decode_err(msg: &'static str) -> DomainError {
    DomainError::new(ErrorKind::InvalidInput, "ORION_H3_QPACK_DECODE", msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_qpack_round_trips_exact_name_ref_and_literal() {
        let headers = vec![
            (String::from(":method"), String::from("GET")),
            (String::from(":path"), String::from("/v1/items")),
            (String::from(":scheme"), String::from("https")),
            (String::from("x-orion-corr"), String::from("abc-123")),
        ];
        let encoded = encode_qpack_static(&headers).expect("encode");
        let decoded = decode_qpack_static(&encoded, 4096).expect("decode");
        assert_eq!(decoded, headers);

        let too_small = decode_qpack_static(&encoded, 64).expect_err("431");
        assert_eq!(too_small.code(), "ORION_H3_QPACK_431");
    }

    #[test]
    fn rejects_101_uppercase_and_connection_headers() {
        assert_eq!(
            validate_h3_headers(&[(String::from(":status"), String::from("101"))])
                .expect_err("101")
                .code(),
            "ORION_H3_STATUS_101"
        );
        assert_eq!(
            validate_h3_headers(&[(String::from("Host"), String::from("a"))])
                .expect_err("upper")
                .code(),
            "ORION_H3_INVALID_HEADER"
        );
        assert_eq!(
            validate_h3_headers(&[(String::from("connection"), String::from("keep-alive"))])
                .expect_err("conn")
                .code(),
            "ORION_H3_INVALID_HEADER"
        );
        assert!(validate_h3_headers(&[(String::from("te"), String::from("trailers"))]).is_ok());
    }
}
