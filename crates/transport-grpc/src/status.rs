//! Canonical 17-code gRPC status taxonomy and `grpc-status-details-bin` helpers.

use core::fmt;

use std::string::String;
use std::vec::Vec;

use orion_contracts::{DomainError, ErrorKind};

use crate::frame::MAX_BIN_METADATA_BYTES;
use crate::status_details::{StatusDetails, decode_status_details, encode_status_details};

/// All 17 canonical HTTP/2 gRPC status codes (`0..=16`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "canonical 17-code gRPC specification")]
pub enum GrpcStatus {
 /// `0` OK.
    Ok = 0,
 /// `1` Cancelled.
    Cancelled = 1,
 /// `2` Unknown.
    Unknown = 2,
 /// `3` `InvalidArgument` (`4xx` — never trips breaker).
    InvalidArgument = 3,
 /// `4` `DeadlineExceeded`.
    DeadlineExceeded = 4,
 /// `5` `NotFound` (`4xx` — never trips breaker).
    NotFound = 5,
 /// `6` `AlreadyExists` (`4xx` — never trips breaker).
    AlreadyExists = 6,
 /// `7` `PermissionDenied` (`4xx` — never trips breaker).
    PermissionDenied = 7,
 /// `8` `ResourceExhausted` (message > 4 MiB or rate limited).
    ResourceExhausted = 8,
 /// `9` `FailedPrecondition` (`4xx` — never trips breaker).
    FailedPrecondition = 9,
 /// `10` Aborted.
    Aborted = 10,
 /// `11` `OutOfRange` (`4xx` — never trips breaker).
    OutOfRange = 11,
 /// `12` Unimplemented.
    Unimplemented = 12,
 /// `13` Internal.
    Internal = 13,
 /// `14` Unavailable (server/breaker failure).
    Unavailable = 14,
 /// `15` `DataLoss`.
    DataLoss = 15,
 /// `16` Unauthenticated (`4xx` — never trips breaker).
    Unauthenticated = 16,
}

impl GrpcStatus {
 /// Returns the canonical numeric gRPC status code (`0..=16`).
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Ok => 0,
            Self::Cancelled => 1,
            Self::Unknown => 2,
            Self::InvalidArgument => 3,
            Self::DeadlineExceeded => 4,
            Self::NotFound => 5,
            Self::AlreadyExists => 6,
            Self::PermissionDenied => 7,
            Self::ResourceExhausted => 8,
            Self::FailedPrecondition => 9,
            Self::Aborted => 10,
            Self::OutOfRange => 11,
            Self::Unimplemented => 12,
            Self::Internal => 13,
            Self::Unavailable => 14,
            Self::DataLoss => 15,
            Self::Unauthenticated => 16,
        }
    }

 /// Parses a numeric gRPC status code (`0..=16`).
    pub const fn from_u8(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::Ok),
            1 => Some(Self::Cancelled),
            2 => Some(Self::Unknown),
            3 => Some(Self::InvalidArgument),
            4 => Some(Self::DeadlineExceeded),
            5 => Some(Self::NotFound),
            6 => Some(Self::AlreadyExists),
            7 => Some(Self::PermissionDenied),
            8 => Some(Self::ResourceExhausted),
            9 => Some(Self::FailedPrecondition),
            10 => Some(Self::Aborted),
            11 => Some(Self::OutOfRange),
            12 => Some(Self::Unimplemented),
            13 => Some(Self::Internal),
            14 => Some(Self::Unavailable),
            15 => Some(Self::DataLoss),
            16 => Some(Self::Unauthenticated),
            _ => None,
        }
    }

 /// Returns `true` if this status is a client-side `4xx` outcome that must not open a breaker.
    pub const fn is_client_error(self) -> bool {
        matches!(
            self,
            Self::InvalidArgument
                | Self::NotFound
                | Self::AlreadyExists
                | Self::PermissionDenied
                | Self::FailedPrecondition
                | Self::OutOfRange
                | Self::Unauthenticated
        )
    }
}

impl fmt::Display for GrpcStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "grpc status {self:?}")
    }
}

impl From<GrpcStatus> for DomainError {
    fn from(status: GrpcStatus) -> Self {
        let (kind, code, msg) = match status {
            GrpcStatus::Ok => (ErrorKind::InvalidInput, "GRPC_OK", "unexpected ok status conversion"),
            GrpcStatus::Cancelled => (ErrorKind::Unavailable, "GRPC_CANCELLED", "grpc call cancelled"),
            GrpcStatus::Unknown => (ErrorKind::Internal, "GRPC_UNKNOWN", "unknown grpc error"),
            GrpcStatus::InvalidArgument => {
                (ErrorKind::InvalidInput, "GRPC_INVALID_ARGUMENT", "invalid grpc argument")
            }
            GrpcStatus::DeadlineExceeded => {
                (ErrorKind::Timeout, "GRPC_DEADLINE_EXCEEDED", "grpc deadline exceeded")
            }
            GrpcStatus::NotFound => (ErrorKind::NotFound, "GRPC_NOT_FOUND", "grpc resource not found"),
            GrpcStatus::AlreadyExists => {
                (ErrorKind::Conflict, "GRPC_ALREADY_EXISTS", "grpc resource already exists")
            }
            GrpcStatus::PermissionDenied => {
                (ErrorKind::Forbidden, "GRPC_PERMISSION_DENIED", "permission denied")
            }
            GrpcStatus::ResourceExhausted => {
                (ErrorKind::RateLimited, "GRPC_RESOURCE_EXHAUSTED", "grpc message exceeds limit")
            }
            GrpcStatus::FailedPrecondition => {
                (ErrorKind::Conflict, "GRPC_FAILED_PRECONDITION", "grpc precondition failed")
            }
            GrpcStatus::Aborted => (ErrorKind::Conflict, "GRPC_ABORTED", "grpc operation aborted"),
            GrpcStatus::OutOfRange => {
                (ErrorKind::InvalidInput, "GRPC_OUT_OF_RANGE", "grpc argument out of range")
            }
            GrpcStatus::Unimplemented => {
                (ErrorKind::InvalidInput, "GRPC_UNIMPLEMENTED", "grpc method unimplemented")
            }
            GrpcStatus::Internal => (ErrorKind::Internal, "GRPC_INTERNAL", "internal grpc error"),
            GrpcStatus::Unavailable => {
                (ErrorKind::Unavailable, "GRPC_UNAVAILABLE", "grpc service unavailable")
            }
            GrpcStatus::DataLoss => (ErrorKind::Internal, "GRPC_DATA_LOSS", "unrecoverable data loss"),
            GrpcStatus::Unauthenticated => {
                (ErrorKind::Unauthorized, "GRPC_UNAUTHENTICATED", "grpc authentication required")
            }
        };
        Self::new(kind, code, msg)
    }
}

/// Encodes a bounded `grpc-status-details-bin` payload with code and message fields.
///
/// # Errors
///
/// Returns [`GrpcStatus::ResourceExhausted`] if the encoded detail exceeds 8 KiB.
pub fn encode_status_details_bin(status: GrpcStatus, message: &str) -> Result<Vec<u8>, GrpcStatus> {
    encode_status_details(
        &StatusDetails {
            code: i32::from(status.as_u8()),
            message: String::from(message),
            details: Vec::new(),
        },
        MAX_BIN_METADATA_BYTES,
    )
}

/// Decodes `grpc-status-details-bin` into `(GrpcStatus, message)`.
///
/// # Errors
///
/// Returns [`GrpcStatus::InvalidArgument`] on malformed or non-UTF-8 details.
pub fn decode_status_details_bin(bytes: &[u8]) -> Result<(GrpcStatus, String), GrpcStatus> {
    let details = decode_status_details(bytes, MAX_BIN_METADATA_BYTES)?;
    let code = u8::try_from(details.code).map_err(|_e| GrpcStatus::InvalidArgument)?;
    let status = GrpcStatus::from_u8(code).ok_or(GrpcStatus::InvalidArgument)?;
    Ok((status, details.message))
}
