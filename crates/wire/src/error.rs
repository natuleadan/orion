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
    /// CRC-32C checksum mismatch.
    CrcMismatch,
    /// Unsupported wire envelope version.
    UnsupportedVersion(u8),
    /// Duplicate or expired sequence rejected by 64-bit replay window.
    ReplayDetected,
    /// Peer protocol version violates minimum anti-rollback policy.
    AntiRollbackRejected,
    /// Truncated frame or TLV field.
    Truncated,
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
            Self::CrcMismatch => f.write_str("CRC-32C checksum mismatch"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported wire version {v}"),
            Self::ReplayDetected => f.write_str("wire replay detected"),
            Self::AntiRollbackRejected => f.write_str("protocol version rollback rejected"),
            Self::Truncated => f.write_str("truncated wire input"),
            Self::InvalidUtf8 => f.write_str("invalid UTF-8 in wire field"),
            Self::DepthExceeded => f.write_str("TLV nesting depth exceeded"),
            Self::InvalidWireType => f.write_str("invalid TLV wire type"),
            Self::EmptyFrame => f.write_str("empty wire frame"),
        }
    }
}

impl core::error::Error for WireError {}
