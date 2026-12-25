//! 5-byte gRPC framing, bounded compression, `*-bin` metadata limits, `Trailers-Only`, and H1 rejection.

use crate::status::GrpcStatus;

/// Default 4 MiB gRPC message size limit.
pub const DEFAULT_MAX_GRPC_MESSAGE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum allowed byte length for `*-bin` gRPC metadata headers (8 KiB).
pub const MAX_BIN_METADATA_BYTES: usize = 8 * 1024;

/// gRPC frame compression flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "binary gRPC compression flag")]
pub enum GrpcCompression {
 /// Uncompressed frame (`0x00`).
    Uncompressed,
 /// Compressed frame (`0x01`).
    Compressed,
}

/// Encodes a length-prefixed gRPC frame (`1B compressed + 4B BE length + payload`).
///
/// # Errors
///
/// Returns [`GrpcStatus::ResourceExhausted`] if `payload.len > max_bytes`.
pub fn encode_grpc_frame(
    compression: GrpcCompression,
    payload: &[u8],
    max_bytes: usize,
) -> Result<Vec<u8>, GrpcStatus> {
    if payload.len() > max_bytes {
        return Err(GrpcStatus::ResourceExhausted);
    }
    let len_u32 = u32::try_from(payload.len()).map_err(|_e| GrpcStatus::ResourceExhausted)?;
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(u8::from(compression == GrpcCompression::Compressed));
    out.extend_from_slice(&len_u32.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decodes one length-prefixed gRPC frame, rejecting invalid flags (`!= 0x00 | 0x01`) and enforcing `max_bytes`.
///
/// # Errors
///
/// Returns [`GrpcStatus::InvalidArgument`] on truncation or illegal compression flag,
/// or [`GrpcStatus::ResourceExhausted`] over `max_bytes`.
pub fn decode_grpc_frame(buf: &[u8], max_bytes: usize) -> Result<(bool, &[u8]), GrpcStatus> {
    if buf.len() < 5 {
        return Err(GrpcStatus::InvalidArgument);
    }
    let compressed = match buf[0] {
        0 => false,
        1 => true,
        _ => return Err(GrpcStatus::InvalidArgument),
    };
    let len = usize::try_from(u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]))
        .map_err(|_e| GrpcStatus::ResourceExhausted)?;
    if len > max_bytes {
        return Err(GrpcStatus::ResourceExhausted);
    }
    let end = 5_usize
        .checked_add(len)
        .ok_or(GrpcStatus::ResourceExhausted)?;
    if buf.len() < end {
        return Err(GrpcStatus::InvalidArgument);
    }
    Ok((compressed, &buf[5..end]))
}

/// Encodes a `gzip`-compressed gRPC frame when `compression` feature is enabled.
///
/// # Errors
///
/// Returns [`GrpcStatus::ResourceExhausted`] if compressed output exceeds `max_bytes`.
#[cfg(feature = "compression")]
pub fn encode_grpc_gzip_frame(payload: &[u8], max_bytes: usize) -> Result<Vec<u8>, GrpcStatus> {
    let gz = orion_codec::gzip_compress(payload);
    encode_grpc_frame(GrpcCompression::Compressed, &gz, max_bytes)
}

/// Decodes a gRPC frame, decompressing `gzip` with `max_bytes` anti-bomb cap if `compressed == true`.
///
/// # Errors
///
/// Returns [`GrpcStatus::InvalidArgument`] or [`GrpcStatus::ResourceExhausted`] on violation.
#[cfg(feature = "compression")]
pub fn decode_grpc_gzip_frame(buf: &[u8], max_bytes: usize) -> Result<Vec<u8>, GrpcStatus> {
    let (compressed, slice) = decode_grpc_frame(buf, max_bytes)?;
    if !compressed {
        return Ok(slice.to_vec());
    }
    orion_codec::gzip_decompress_bounded(slice, max_bytes).map_err(|_e| GrpcStatus::ResourceExhausted)
}

/// Validates gRPC metadata headers, rejecting `*-bin` values exceeding 8 KiB.
///
/// # Errors
///
/// Returns [`GrpcStatus::ResourceExhausted`] if any `*-bin` entry exceeds 8 KiB.
pub fn validate_grpc_metadata(headers: &[(&str, &[u8])]) -> Result<(), GrpcStatus> {
    validate_grpc_metadata_with_limit(headers, MAX_BIN_METADATA_BYTES)
}

/// Validates metadata under a caller-chosen binary-value ceiling.
///
/// # Errors
///
/// Returns [`GrpcStatus::ResourceExhausted`] if any `*-bin` entry exceeds `max_bin_bytes`.
pub fn validate_grpc_metadata_with_limit(headers: &[(&str, &[u8])], max_bin_bytes: usize) -> Result<(), GrpcStatus> {
    for &(name, value) in headers {
        if name.to_ascii_lowercase().ends_with("-bin") && value.len() > max_bin_bytes {
            return Err(GrpcStatus::ResourceExhausted);
        }
    }
    Ok(())
}

/// Builds HTTP/2 `Trailers-Only` gRPC error headers.
pub fn build_trailers_only_headers(
    status: GrpcStatus,
    message: &str,
) -> Vec<(&'static str, String)> {
    vec![
        ("content-type", String::from("application/grpc")),
        ("grpc-status", format!("{}", status.as_u8())),
        ("grpc-message", String::from(message)),
    ]
}

/// Rejects HTTP/1.x requests on gRPC endpoints, requiring HTTP/2.
///
/// # Errors
///
/// Returns [`GrpcStatus::InvalidArgument`] when `is_http2` is false (`HttpProtocol::Http1`).
pub const fn reject_http1_grpc(protocol: GrpcHttpProtocol) -> Result<(), GrpcStatus> {
    match protocol {
        GrpcHttpProtocol::Http2 => Ok(()),
        GrpcHttpProtocol::Http1 => Err(GrpcStatus::InvalidArgument),
    }
}

/// HTTP wire version presented to a gRPC handler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "binary HTTP/1 vs HTTP/2 protocol check")]
pub enum GrpcHttpProtocol {
 /// HTTP/1.0 or HTTP/1.1 (rejected for gRPC).
    Http1,
 /// HTTP/2 (required for gRPC).
    Http2,
}
