//! Small `Copy` `#![no_std]` error type for `orion-wire` (`core::error::Error`).

use core::fmt;

/// Portable wire encoding, framing, and anti-replay errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum WireError {
 /// Caller-supplied slice is smaller than required.
    BufferTooSmall {
 /// Bytes required.
        required: usize,
 /// Bytes available.
        available: usize,
    },
 /// Frame exceeds configured maximum length.
    FrameTooLarge,
 /// Non-canonical or overflowing LEB128 varint.
    InvalidVarint,
 /// Corrupt COBS encoding.
    InvalidCobs,
 /// Checksum mismatch (CRC-32C or CRC-16).
    CrcMismatch,
 /// Frame HMAC verification failed.
    HmacMismatch,
 /// Replay window exhausted at `u64::MAX`; key rotation required.
    RotationRequired,
 /// Bounded envelope metadata exceeded entry or byte limit.
    MetadataTooLarge,
 /// Signed protocol manifest signature verification failed.
    InvalidManifestSignature,
 /// Unsupported wire envelope version.
    UnsupportedVersion(u8),
 /// Duplicate or expired sequence rejected by 64-bit replay window.
    ReplayDetected,
 /// Peer protocol version violates minimum anti-rollback policy.
    AntiRollbackRejected,
 /// Truncated frame or TLV field.
    Truncated,
 /// Server key-confirmation tag did not match the derived secrets.
    ConfirmationMismatch,
 /// Traffic key was used past its hard rejection deadline.
    RejectedAfterTime,
    /// Session lifetime elapsed; a fresh handshake is required.
    SessionExpired,
 /// Operation is not valid in the current session state.
    InvalidSessionState,
 /// Invalid UTF-8 string in wire payload.
    InvalidUtf8,
 /// TLV nesting depth exceeded.
    DepthExceeded,
 /// Unknown or forbidden TLV wire type.
    InvalidWireType,
 /// Empty frame received.
    EmptyFrame,
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BufferTooSmall { required, available } => {
                write!(f, "buffer too small: need {required}, have {available}")
            }
            Self::FrameTooLarge => f.write_str("frame exceeds maximum size"),
            Self::InvalidVarint => f.write_str("invalid or non-canonical varint"),
            Self::InvalidCobs => f.write_str("invalid COBS framing"),
            Self::CrcMismatch => f.write_str("wire checksum mismatch"),
            Self::HmacMismatch => f.write_str("wire HMAC verification failed"),
            Self::RotationRequired => f.write_str("replay sequence exhausted; key rotation required"),
            Self::MetadataTooLarge => f.write_str("envelope metadata exceeds maximum bounds"),
            Self::InvalidManifestSignature => f.write_str("signed manifest verification failed"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported wire version {v}"),
            Self::ReplayDetected => f.write_str("wire replay detected"),
            Self::AntiRollbackRejected => f.write_str("protocol version rollback rejected"),
            Self::Truncated => f.write_str("truncated wire input"),
            Self::ConfirmationMismatch => f.write_str("handshake confirmation mismatch"),
            Self::RejectedAfterTime => f.write_str("traffic key rejected after deadline"),
            Self::SessionExpired => f.write_str("session expired"),
            Self::InvalidSessionState => f.write_str("invalid session state"),
            Self::InvalidUtf8 => f.write_str("invalid UTF-8 in wire field"),
            Self::DepthExceeded => f.write_str("TLV nesting depth exceeded"),
            Self::InvalidWireType => f.write_str("invalid TLV wire type"),
            Self::EmptyFrame => f.write_str("empty wire frame"),
        }
    }
}

impl core::error::Error for WireError {}

impl From<WireError> for orion_contracts::DomainError {
    fn from(value: WireError) -> Self {
        use orion_contracts::ErrorKind;
        let (kind, code, message) = match value {
            WireError::BufferTooSmall { .. } => {
                (ErrorKind::InvalidInput, "WIRE_BUFFER_TOO_SMALL", "buffer too small")
            }
            WireError::FrameTooLarge => {
                (ErrorKind::PayloadTooLarge, "WIRE_FRAME_TOO_LARGE", "frame exceeds maximum size")
            }
            WireError::MetadataTooLarge => {
                (ErrorKind::PayloadTooLarge, "WIRE_METADATA_TOO_LARGE", "envelope metadata too large")
            }
            WireError::InvalidVarint => {
                (ErrorKind::InvalidInput, "WIRE_INVALID_VARINT", "invalid or non-canonical varint")
            }
            WireError::InvalidCobs => {
                (ErrorKind::InvalidInput, "WIRE_INVALID_COBS", "invalid COBS framing")
            }
            WireError::CrcMismatch => {
                (ErrorKind::InvalidInput, "WIRE_CRC_MISMATCH", "wire checksum mismatch")
            }
            WireError::Truncated => {
                (ErrorKind::InvalidInput, "WIRE_TRUNCATED", "truncated wire input")
            }
            WireError::InvalidUtf8 => {
                (ErrorKind::InvalidInput, "WIRE_INVALID_UTF8", "invalid UTF-8 in wire field")
            }
            WireError::DepthExceeded => {
                (ErrorKind::InvalidInput, "WIRE_DEPTH_EXCEEDED", "TLV nesting depth exceeded")
            }
            WireError::InvalidWireType => {
                (ErrorKind::InvalidInput, "WIRE_INVALID_TYPE", "invalid TLV wire type")
            }
            WireError::EmptyFrame => {
                (ErrorKind::InvalidInput, "WIRE_EMPTY_FRAME", "empty wire frame")
            }
            WireError::UnsupportedVersion(_) => {
                (ErrorKind::InvalidInput, "WIRE_UNSUPPORTED_VERSION", "unsupported wire version")
            }
            WireError::HmacMismatch => {
                (ErrorKind::Unauthorized, "WIRE_HMAC_MISMATCH", "wire HMAC verification failed")
            }
            WireError::InvalidManifestSignature => (
                ErrorKind::Unauthorized,
                "WIRE_INVALID_MANIFEST_SIG",
                "signed manifest verification failed",
            ),
            WireError::ConfirmationMismatch => (
                ErrorKind::Unauthorized,
                "WIRE_CONFIRMATION_MISMATCH",
                "handshake confirmation mismatch",
            ),
            WireError::RejectedAfterTime => {
                (ErrorKind::Unauthorized, "WIRE_REJECTED_AFTER_TIME", "traffic key rejected after deadline")
            }
            WireError::SessionExpired => {
                (ErrorKind::Unauthorized, "WIRE_SESSION_EXPIRED", "session expired")
            }
            WireError::RotationRequired => {
                (ErrorKind::Conflict, "WIRE_ROTATION_REQUIRED", "key rotation required")
            }
            WireError::ReplayDetected => {
                (ErrorKind::Conflict, "WIRE_REPLAY_DETECTED", "wire replay detected")
            }
            WireError::AntiRollbackRejected => {
                (ErrorKind::Conflict, "WIRE_ANTI_ROLLBACK", "protocol version rollback rejected")
            }
            WireError::InvalidSessionState => {
                (ErrorKind::Conflict, "WIRE_INVALID_SESSION_STATE", "invalid session state")
            }
        };
        Self::new(kind, code, message)
    }
}

#[cfg(test)]
mod tests {
    use orion_contracts::{DomainError, ErrorKind};

    use super::WireError;

    #[test]
    fn wire_error_converts_to_domain_error_in_core() {
        let auth = DomainError::from(WireError::HmacMismatch);
        assert_eq!(auth.kind(), ErrorKind::Unauthorized);
        assert_eq!(auth.code(), "WIRE_HMAC_MISMATCH");
        assert_eq!(DomainError::from(WireError::ReplayDetected).kind(), ErrorKind::Conflict);
        assert_eq!(DomainError::from(WireError::FrameTooLarge).kind(), ErrorKind::PayloadTooLarge);
        assert_eq!(
            DomainError::from(WireError::BufferTooSmall { required: 8, available: 2 }).code(),
            "WIRE_BUFFER_TOO_SMALL"
        );
    }
}
