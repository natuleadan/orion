//! HTTP/2 gRPC transport adapter with length-prefixed framing, per-method breaker, and `GrpcClient`.

use std::collections::BTreeMap;

#[cfg(feature = "wire-gateway")]
pub mod gateway;

#[cfg(feature = "wire-gateway")]
pub use gateway::{GatewayOperation, WireGateway};
use std::fmt;

use orion_contracts::{DomainError, ErrorKind};
use orion_resilience::{CallOutcome, TripGate};

/// gRPC status codes aligned with HTTP/2 gRPC specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "canonical gRPC status subset")]
pub enum GrpcStatus {
    /// `0` OK.
    Ok = 0,
    /// `3` `InvalidArgument` (`4xx` — never trips breaker).
    InvalidArgument = 3,
    /// `7` `PermissionDenied` (`4xx` — never trips breaker).
    PermissionDenied = 7,
    /// `8` `ResourceExhausted` (message > 4 MiB).
    ResourceExhausted = 8,
    /// `13` Internal.
    Internal = 13,
    /// `14` Unavailable (server/breaker failure).
    Unavailable = 14,
}

impl fmt::Display for GrpcStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "grpc status {self:?}")
    }
}

impl From<GrpcStatus> for DomainError {
    fn from(status: GrpcStatus) -> Self {
        let (kind, code, msg) = match status {
            GrpcStatus::Ok => (ErrorKind::Internal, "GRPC_OK", "ok"),
            GrpcStatus::InvalidArgument => {
                (ErrorKind::InvalidInput, "GRPC_INVALID_ARGUMENT", "invalid grpc argument")
            }
            GrpcStatus::PermissionDenied => {
                (ErrorKind::Forbidden, "GRPC_PERMISSION_DENIED", "permission denied")
            }
            GrpcStatus::ResourceExhausted => {
                (ErrorKind::RateLimited, "GRPC_RESOURCE_EXHAUSTED", "grpc message exceeds limit")
            }
            GrpcStatus::Internal => (ErrorKind::Internal, "GRPC_INTERNAL", "internal grpc error"),
            GrpcStatus::Unavailable => {
                (ErrorKind::Unavailable, "GRPC_UNAVAILABLE", "grpc service unavailable")
            }
        };
        Self::new(kind, code, msg)
    }
}

/// Default 4 MiB gRPC message size limit.
pub const DEFAULT_MAX_GRPC_MESSAGE_BYTES: usize = 4 * 1024 * 1024;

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
/// Returns [`GrpcStatus::ResourceExhausted`] if `payload.len() > max_bytes`.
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

/// Decodes one length-prefixed gRPC frame, enforcing `max_bytes`.
///
/// # Errors
///
/// Returns [`GrpcStatus::InvalidArgument`] on truncation or [`GrpcStatus::ResourceExhausted`] over `max_bytes`.
pub fn decode_grpc_frame(buf: &[u8], max_bytes: usize) -> Result<(bool, &[u8]), GrpcStatus> {
    if buf.len() < 5 {
        return Err(GrpcStatus::InvalidArgument);
    }
    let compressed = buf[0] != 0;
    let len = usize::try_from(u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]))
        .map_err(|_e| GrpcStatus::ResourceExhausted)?;
    if len > max_bytes {
        return Err(GrpcStatus::ResourceExhausted);
    }
    if buf.len() < 5 + len {
        return Err(GrpcStatus::InvalidArgument);
    }
    Ok((compressed, &buf[5..5 + len]))
}

/// Per-method HTTP/2 gRPC client with isolated circuit breakers (`4xx` never opens breaker).
#[derive(Debug, Clone)]
pub struct GrpcClient {
    failure_threshold: u32,
    cooldown_ms: u64,
    breakers: BTreeMap<String, TripGate>,
}

impl GrpcClient {
    /// Creates a [`GrpcClient`].
    pub const fn new(failure_threshold: u32, cooldown_ms: u64) -> Self {
        Self {
            failure_threshold,
            cooldown_ms,
            breakers: BTreeMap::new(),
        }
    }

    /// Checks whether a call to `method` (e.g. `"/orion.v1.Auth/Verify"`) is allowed at `now_ms`.
    ///
    /// # Errors
    ///
    /// Returns [`GrpcStatus::Unavailable`] if the per-method breaker is open.
    pub fn allow_method(&mut self, method: &str, now_ms: u64) -> Result<(), GrpcStatus> {
        let cb = self
            .breakers
            .entry(String::from(method))
            .or_insert_with(|| TripGate::new(self.failure_threshold, self.cooldown_ms));
        cb.allow(now_ms, None).map_err(|_e| GrpcStatus::Unavailable)
    }

    /// Records the outcome for `method` (`InvalidArgument`/`PermissionDenied` never trip breaker).
    pub fn record_status(&mut self, method: &str, status: GrpcStatus, now_ms: u64) {
        let cb = self
            .breakers
            .entry(String::from(method))
            .or_insert_with(|| TripGate::new(self.failure_threshold, self.cooldown_ms));
        let outcome = match status {
            GrpcStatus::Ok => CallOutcome::Success,
            GrpcStatus::InvalidArgument | GrpcStatus::PermissionDenied => CallOutcome::ClientError,
            GrpcStatus::ResourceExhausted | GrpcStatus::Internal | GrpcStatus::Unavailable => {
                CallOutcome::ServerFailure
            }
        };
        cb.record_outcome(outcome, now_ms, None);
    }
}

/// Fuzz-target entry helper for `fuzz_grpc_frames`.
pub fn fuzz_parse_grpc(data: &[u8]) {
    let _ = decode_grpc_frame(data, DEFAULT_MAX_GRPC_MESSAGE_BYTES);
}
