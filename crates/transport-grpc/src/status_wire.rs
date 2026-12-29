//! gRPC HTTP/2 status translation, `grpc-message` percent-encoding, and trailer validation.

use std::string::String;
use std::vec::Vec;

use crate::status::GrpcStatus;

const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

/// Maps a non-gRPC HTTP status code (including HTTP 200 without `grpc-status`) to [`GrpcStatus`].
#[must_use]
pub const fn status_from_http_code(http_status: u16) -> GrpcStatus {
    match http_status {
        400 => GrpcStatus::Internal,
        401 => GrpcStatus::Unauthenticated,
        403 => GrpcStatus::PermissionDenied,
        404 => GrpcStatus::Unimplemented,
        429 | 502 | 503 | 504 => GrpcStatus::Unavailable,
        _ => GrpcStatus::Unknown,
    }
}

/// Maps an HTTP/2 `RST_STREAM` error code (RFC 9113 §7) to [`GrpcStatus`].
#[must_use]
pub const fn status_from_h2_reset(h2_error_code: u32) -> GrpcStatus {
    match h2_error_code {
        7 => GrpcStatus::Unavailable,       // REFUSED_STREAM
        8 => GrpcStatus::Cancelled,         // CANCEL
        11 => GrpcStatus::ResourceExhausted, // ENHANCE_YOUR_CALM
        12 => GrpcStatus::PermissionDenied, // INADEQUATE_SECURITY
        _ => GrpcStatus::Internal,
    }
}

/// Parses a strict ASCII wire `grpc-status` value (`"0"`..=`"16"`, no leading zeros or whitespace).
///
/// # Errors
///
/// Returns [`GrpcStatus::Unknown`] if the wire bytes are not a canonical code in `0..=16`.
pub fn parse_wire_grpc_status(bytes: &[u8]) -> Result<GrpcStatus, GrpcStatus> {
    if bytes.is_empty() || bytes.len() > 2 {
        return Err(GrpcStatus::Unknown);
    }
    if bytes.len() == 2 && bytes[0] == b'0' {
        return Err(GrpcStatus::Unknown);
    }
    if !bytes.iter().all(u8::is_ascii_digit) {
        return Err(GrpcStatus::Unknown);
    }
    let text = core::str::from_utf8(bytes).map_err(|_e| GrpcStatus::Unknown)?;
    let code: u8 = text.parse().map_err(|_e| GrpcStatus::Unknown)?;
    GrpcStatus::from_u8(code).ok_or(GrpcStatus::Unknown)
}

/// Percent-encodes a `grpc-message` value per the gRPC over HTTP/2 specification.
///
/// Encodes `%`, control bytes, non-ASCII bytes, and leading/trailing spaces as uppercase `%XX`.
#[must_use]
pub fn encode_grpc_message(message: &str) -> String {
    let bytes = message.as_bytes();
    let mut out = String::with_capacity(bytes.len());
    for (idx, &byte) in bytes.iter().enumerate() {
        let edge_space = byte == b' ' && (idx == 0 || idx + 1 == bytes.len());
        let printable_safe = (0x20..=0x7e).contains(&byte) && byte != b'%' && !edge_space;
        if printable_safe {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX_UPPER[usize::from(byte >> 4)]));
            out.push(char::from(HEX_UPPER[usize::from(byte & 0x0f)]));
        }
    }
    out
}

/// Decodes a percent-encoded `grpc-message` header value tolerantly.
///
/// Malformed `%` sequences remain literal; invalid UTF-8 sequences decode lossily.
#[must_use]
pub fn decode_grpc_message(raw: &[u8]) -> String {
    let mut bytes = Vec::with_capacity(raw.len());
    let mut idx = 0_usize;
    while idx < raw.len() {
        if raw[idx] == b'%'
            && idx + 2 < raw.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(raw[idx + 1]), hex_nibble(raw[idx + 2]))
        {
            bytes.push((hi << 4) | lo);
            idx += 3;
            continue;
        }
        bytes.push(raw[idx]);
        idx += 1;
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Validates a gRPC response header/trailer block and resolves `(GrpcStatus, decoded_message)`.
///
/// Enforces:
/// - Duplicate `grpc-encoding` headers fail with [`GrpcStatus::Internal`].
/// - Duplicate `grpc-status` headers fail with [`GrpcStatus::Internal`].
/// - Missing `grpc-status` maps `http_status` via [`status_from_http_code`] (HTTP 200 -> `Unknown`).
///
/// # Errors
///
/// Returns [`GrpcStatus::Internal`] on protocol violations (duplicate `grpc-encoding` or `grpc-status`).
pub fn resolve_grpc_response_status(
    headers: &[(&str, &str)],
    http_status: u16,
) -> Result<(GrpcStatus, String), GrpcStatus> {
    let mut encoding_seen = false;
    let mut status_code: Option<GrpcStatus> = None;
    let mut message = String::new();

    for &(name, value) in headers {
        if name.eq_ignore_ascii_case("grpc-encoding") {
            if encoding_seen {
                return Err(GrpcStatus::Internal);
            }
            encoding_seen = true;
        } else if name.eq_ignore_ascii_case("grpc-status") {
            if status_code.is_some() {
                return Err(GrpcStatus::Internal);
            }
            status_code = Some(parse_wire_grpc_status(value.as_bytes())?);
        } else if name.eq_ignore_ascii_case("grpc-message") {
            message = decode_grpc_message(value.as_bytes());
        }
    }

    match status_code {
        Some(code) => Ok((code, message)),
        None => Ok((status_from_http_code(http_status), message)),
    }
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        decode_grpc_message, encode_grpc_message, parse_wire_grpc_status,
        resolve_grpc_response_status, status_from_h2_reset, status_from_http_code,
    };
    use crate::status::GrpcStatus;

    #[test]
    fn maps_http_and_h2_reset_codes_and_percent_encodes_messages() {
        assert_eq!(status_from_http_code(200), GrpcStatus::Unknown);
        assert_eq!(status_from_http_code(400), GrpcStatus::Internal);
        assert_eq!(status_from_http_code(401), GrpcStatus::Unauthenticated);
        assert_eq!(status_from_http_code(403), GrpcStatus::PermissionDenied);
        assert_eq!(status_from_http_code(404), GrpcStatus::Unimplemented);
        assert_eq!(status_from_http_code(503), GrpcStatus::Unavailable);

        assert_eq!(status_from_h2_reset(7), GrpcStatus::Unavailable);
        assert_eq!(status_from_h2_reset(8), GrpcStatus::Cancelled);
        assert_eq!(status_from_h2_reset(11), GrpcStatus::ResourceExhausted);
        assert_eq!(status_from_h2_reset(12), GrpcStatus::PermissionDenied);

        let encoded = encode_grpc_message(" 100% ok\n ");
        assert_eq!(encoded, "%20100%25 ok%0A%20");
        assert_eq!(decode_grpc_message(encoded.as_bytes()), " 100% ok\n ");
        assert_eq!(decode_grpc_message(b"raw%ZZtail"), "raw%ZZtail");

        assert_eq!(parse_wire_grpc_status(b"0"), Ok(GrpcStatus::Ok));
        assert_eq!(parse_wire_grpc_status(b"01"), Err(GrpcStatus::Unknown));
    }

    #[test]
    fn trailer_resolver_rejects_duplicate_encoding_and_maps_missing_status_on_200() {
        let dup_enc = [("grpc-encoding", "gzip"), ("grpc-encoding", "identity")];
        assert_eq!(resolve_grpc_response_status(&dup_enc, 200), Err(GrpcStatus::Internal));

        let missing = [("content-type", "application/grpc")];
        assert_eq!(
            resolve_grpc_response_status(&missing, 200),
            Ok((GrpcStatus::Unknown, String::new()))
        );
    }
}
