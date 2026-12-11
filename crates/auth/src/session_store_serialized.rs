//! Bounded snapshot encoding and typed errors for [`VolatileSessionStore`].
//!
//! The encoder is deterministic and little-endian. It writes only the caller's
//! current identifier, so an identifier rotated away by anti-fixation is never
//! written back into the snapshot.

use alloc::vec::Vec;
use core::fmt;

/// Fixed byte overhead of a snapshot: two `u32` lengths and two `u64` deadlines.
const SNAPSHOT_OVERHEAD: usize = 4 + 4 + 8 + 8;

/// Error returned when a session snapshot cannot be produced within its budget.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SerializedSessionError {
    /// No live session exists for the supplied identifier.
    UnknownSession,
    /// A length-prefixed field cannot be represented in a `u32`.
    FieldTooLong {
        /// Length of the offending field in bytes.
        bytes: usize,
    },
    /// The encoded snapshot exceeds the configured byte budget.
    TooLarge {
        /// Number of bytes the snapshot requires.
        bytes: usize,
        /// Configured byte budget.
        limit: usize,
    },
    /// The session had already expired at the clock reading.
    Expired {
        /// Monotonic clock reading in milliseconds.
        now_ms: u64,
        /// Earlier absolute or idle deadline in milliseconds.
        expires_at_ms: u64,
    },
}

impl fmt::Display for SerializedSessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownSession => f.write_str("unknown session"),
            Self::FieldTooLong { bytes } => write!(f, "serialized field too long: {bytes} bytes"),
            Self::TooLarge { bytes, limit } => {
                write!(f, "serialized session too large: {bytes} bytes exceeds {limit}")
            }
            Self::Expired {
                now_ms,
                expires_at_ms,
            } => write!(f, "session expired at {expires_at_ms} ms, now {now_ms} ms"),
        }
    }
}

impl core::error::Error for SerializedSessionError {}

const _: fn() = || {
    fn assert_core_error<T: core::error::Error>() {}
    assert_core_error::<SerializedSessionError>();
};

/// Encodes one length-prefixed UTF-8 field into `out`.
fn encode_field(out: &mut Vec<u8>, value: &str) -> Result<(), SerializedSessionError> {
    let len = u32::try_from(value.len())
        .map_err(|_error| SerializedSessionError::FieldTooLong { bytes: value.len() })?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(value.as_bytes());
    Ok(())
}

/// Encodes a snapshot after enforcing the byte budget.
pub(super) fn encode_snapshot(
    session_id: &str,
    subject: &str,
    abs_expires_at_ms: u64,
    idle_expires_at_ms: u64,
    max_bytes: usize,
) -> Result<Vec<u8>, SerializedSessionError> {
    let bytes = session_id
        .len()
        .saturating_add(subject.len())
        .saturating_add(SNAPSHOT_OVERHEAD);
    if max_bytes > 0 && bytes > max_bytes {
        return Err(SerializedSessionError::TooLarge {
            bytes,
            limit: max_bytes,
        });
    }
    let mut out = Vec::with_capacity(bytes);
    encode_field(&mut out, session_id)?;
    encode_field(&mut out, subject)?;
    out.extend_from_slice(&abs_expires_at_ms.to_le_bytes());
    out.extend_from_slice(&idle_expires_at_ms.to_le_bytes());
    Ok(out)
}
