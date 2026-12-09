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
