//! Portable protocol versioning, binary stream frames, capabilities, and peer identity.

use core::fmt;

use crate::error::{DomainError, ErrorKind};

#[cfg(feature = "alloc")]
use alloc::collections::BTreeSet;
#[cfg(feature = "alloc")]
use alloc::string::String;

/// Semantic protocol version with anti-rollback comparison and LE encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProtocolVersion {
 /// Major breaking protocol version.
    pub major: u16,
 /// Minor backwards-compatible feature version.
    pub minor: u16,
 /// Patch revision.
    pub patch: u16,
}

impl ProtocolVersion {
 /// Current baseline Orion wire protocol version (`1.0.0`).
    pub const CURRENT: Self = Self::new(1, 0, 0);

 /// Creates a new [`ProtocolVersion`].
    pub const fn new(major: u16, minor: u16, patch: u16) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }

 /// Returns `true` if `self` satisfies the minimum anti-rollback version.
    pub const fn meets_minimum(self, min_version: Self) -> bool {
        if self.major != min_version.major {
            return self.major > min_version.major;
        }
        if self.minor != min_version.minor {
            return self.minor > min_version.minor;
        }
        self.patch >= min_version.patch
    }

 /// Returns `true` if `self` and `other` share the same major protocol version.
    pub const fn is_compatible_with(self, other: Self) -> bool {
        self.major == other.major
    }

 /// Encodes into 6 little-endian bytes (`major`, `minor`, `patch`).
    pub const fn to_le_bytes(self) -> [u8; 6] {
        let maj = self.major.to_le_bytes();
        let min = self.minor.to_le_bytes();
        let pat = self.patch.to_le_bytes();
        [maj[0], maj[1], min[0], min[1], pat[0], pat[1]]
    }

 /// Decodes from 6 little-endian bytes.
    pub const fn from_le_bytes(bytes: [u8; 6]) -> Self {
        Self {
            major: u16::from_le_bytes([bytes[0], bytes[1]]),
            minor: u16::from_le_bytes([bytes[2], bytes[3]]),
            patch: u16::from_le_bytes([bytes[4], bytes[5]]),
        }
    }
}

impl fmt::Display for ProtocolVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// 2-bit scheduling priority (`Emergency > Control > Normal > Bulk`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[expect(clippy::exhaustive_enums, reason = "closed 2-bit wire priority")]
pub enum Priority {
 /// Lowest-priority background transfer.
    Bulk = 0,
 /// Standard request/response traffic.
    #[default]
    Normal = 1,
 /// Control-plane and health signaling.
    Control = 2,
 /// Highest-priority emergency preemption lane.
    Emergency = 3,
}

impl Priority {
 /// Converts a 2-bit integer (`0..=3`) into a [`Priority`].
 ///
 /// # Errors
 ///
 /// Returns [`ErrorKind::InvalidInput`] if `bits > 3`.
    pub const fn from_bits(bits: u8) -> Result<Self, DomainError> {
        match bits {
            0 => Ok(Self::Bulk),
            1 => Ok(Self::Normal),
            2 => Ok(Self::Control),
            3 => Ok(Self::Emergency),
            _ => Err(DomainError::new(
                ErrorKind::InvalidInput,
                "WIRE_PRIORITY_INVALID",
                "priority bits must be in 0..=3",
            )),
        }
    }

 /// Returns the 2-bit wire representation (`0..=3`).
    pub const fn to_bits(self) -> u8 {
        match self {
            Self::Bulk => 0,
            Self::Normal => 1,
            Self::Control => 2,
            Self::Emergency => 3,
        }
    }
}

/// Typed 8-bit wire flags with 2-bit priority encoded in bits `0..=1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct WireFlags(u8);

impl WireFlags {
 /// Compressed payload flag (bit 2).
    pub const COMPRESSED: u8 = 0b0000_0100;
 /// Encrypted/authenticated payload flag (bit 3).
    pub const AUTHENTICATED: u8 = 0b0000_1000;
 /// End-of-stream marker flag (bit 4).
    pub const END_OF_STREAM: u8 = 0b0001_0000;

 /// Constructs [`WireFlags`] from priority and optional upper flag bits.
    pub const fn new(priority: Priority, upper_flags: u8) -> Self {
        Self((upper_flags & 0b1111_1100) | priority.to_bits())
    }

 /// Wraps a raw flag byte.
    pub const fn from_raw(raw: u8) -> Self {
        Self(raw)
    }

 /// Returns the raw flag byte.
    pub const fn raw(self) -> u8 {
        self.0
    }

 /// Extracts the 2-bit [`Priority`].
    pub const fn priority(self) -> Priority {
        match self.0 & 0b0000_0011 {
            0 => Priority::Bulk,
            1 => Priority::Normal,
            2 => Priority::Control,
            _ => Priority::Emergency,
        }
    }

 /// Returns `true` if all bits in `mask` are set.
    pub const fn has_flag(self, mask: u8) -> bool {
        (self.0 & mask) == mask
    }
}

/// Stream frame classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[expect(clippy::exhaustive_enums, reason = "closed 2-bit stream frame kind")]
pub enum StreamFrameKind {
 /// Application payload frame.
    #[default]
    Data = 0,
 /// Protocol control frame.
    Control = 1,
 /// Liveness heartbeat frame.
    Heartbeat = 2,
 /// Graceful stream termination frame.
    EndOfStream = 3,
}

impl StreamFrameKind {
 /// Encodes the frame kind as a `u8`.
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::Data => 0,
            Self::Control => 1,
            Self::Heartbeat => 2,
            Self::EndOfStream => 3,
        }
    }

 /// Decodes a frame kind from a `u8`.
 ///
 /// # Errors
 ///
 /// Returns [`ErrorKind::InvalidInput`] if `raw > 3`.
    pub const fn from_u8(raw: u8) -> Result<Self, DomainError> {
        match raw {
            0 => Ok(Self::Data),
            1 => Ok(Self::Control),
            2 => Ok(Self::Heartbeat),
            3 => Ok(Self::EndOfStream),
            _ => Err(DomainError::new(
                ErrorKind::InvalidInput,
                "FRAME_KIND_INVALID",
                "unknown stream frame kind",
            )),
        }
    }
}

/// Minimum binary stream chunk length (64 KiB).
pub const MIN_CHUNK_BYTES: u64 = 64 * 1024;

/// Maximum binary stream chunk length (1 MiB).
pub const MAX_CHUNK_BYTES: u64 = 1024 * 1024;

/// Validates a binary stream chunk length against the 64 KiB–1 MiB range.
///
/// # Examples
///
/// ```
/// use orion_contracts::{MIN_CHUNK_BYTES, validate_chunk_len};
///
/// assert!(validate_chunk_len(MIN_CHUNK_BYTES).is_ok());
/// assert!(validate_chunk_len(MIN_CHUNK_BYTES - 1).is_err());
/// ```
///
/// # Errors
///
/// Returns [`DomainError`] with [`ErrorKind::InvalidInput`] when `len` is
/// below [`MIN_CHUNK_BYTES`] or above [`MAX_CHUNK_BYTES`].
pub const fn validate_chunk_len(len: u64) -> Result<(), DomainError> {
    if len < MIN_CHUNK_BYTES || len > MAX_CHUNK_BYTES {
        return Err(DomainError::new(
            ErrorKind::InvalidInput,
            "STREAM_CHUNK_OUT_OF_RANGE",
            "stream chunk length outside 64 KiB..=1 MiB",
        ));
    }
    Ok(())
}

/// Fixed 34-byte little-endian binary header for high-throughput stream frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StreamFrameHeader {
 /// Logical stream identifier.
    pub stream_id: u64,
 /// Monotonic per-stream sequence number.
    pub seq: u64,
 /// Sender timestamp in Unix milliseconds.
    pub timestamp_ms: u64,
 /// Payload byte length (`u64` fixed width).
    pub payload_len: u64,
 /// Frame kind.
    pub kind: StreamFrameKind,
 /// Scheduling priority.
    pub priority: Priority,
}

impl StreamFrameHeader {
 /// Encoded binary header size in bytes.
    pub const ENCODED_LEN: usize = 34;

 /// Encodes the header into a 34-byte little-endian buffer.
    pub const fn encode_le(self) -> [u8; Self::ENCODED_LEN] {
        let sid = self.stream_id.to_le_bytes();
        let seq = self.seq.to_le_bytes();
        let ts = self.timestamp_ms.to_le_bytes();
        let len = self.payload_len.to_le_bytes();
        let flags = WireFlags::new(self.priority, 0).raw();
        [
            sid[0], sid[1], sid[2], sid[3], sid[4], sid[5], sid[6], sid[7],
            seq[0], seq[1], seq[2], seq[3], seq[4], seq[5], seq[6], seq[7],
            ts[0], ts[1], ts[2], ts[3], ts[4], ts[5], ts[6], ts[7],
            len[0], len[1], len[2], len[3], len[4], len[5], len[6], len[7],
            self.kind.to_u8(),
            flags,
        ]
    }

 /// Decodes a 34-byte little-endian header.
 ///
 /// # Errors
 ///
 /// Returns [`ErrorKind::InvalidInput`] if the frame kind byte is invalid or
    /// the encoded payload length is outside the 64 KiB–1 MiB chunk range.
    pub fn decode_le(buf: &[u8; Self::ENCODED_LEN]) -> Result<Self, DomainError> {
        let kind = StreamFrameKind::from_u8(buf[32])?;
        let flags = WireFlags::from_raw(buf[33]);
        let payload_len = u64::from_le_bytes([
            buf[24], buf[25], buf[26], buf[27], buf[28], buf[29], buf[30], buf[31],
        ]);
        validate_chunk_len(payload_len)?;
        Ok(Self {
            stream_id: u64::from_le_bytes([
                buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
            ]),
            seq: u64::from_le_bytes([
                buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
            ]),
            timestamp_ms: u64::from_le_bytes([
                buf[16], buf[17], buf[18], buf[19], buf[20], buf[21], buf[22], buf[23],
            ]),
            payload_len,
            kind,
            priority: flags.priority(),
        })
    }
}

/// Bounded streaming frame envelope for high-throughput telemetry and RPC streams.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamFrame<T> {
 /// Logical stream identifier.
    pub stream_id: u64,
 /// Monotonic sequence number.
    pub seq: u64,
 /// Frame timestamp in Unix milliseconds.
    pub timestamp_ms: u64,
 /// Frame kind.
    pub kind: StreamFrameKind,
 /// Scheduling priority.
    pub priority: Priority,
 /// Frame payload.
    pub payload: T,
}

/// Portable Unix/IPC peer credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PeerCredentials {
 /// Effective user ID.
    pub uid: u32,
 /// Effective group ID.
    pub gid: u32,
 /// Optional peer process ID.
    pub pid: Option<i32>,
}

/// Negotiable capability manifest with deterministic intersection and anti-downgrade.
#[cfg(feature = "alloc")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityManifest {
 /// Advertised protocol version.
    pub protocol_version: ProtocolVersion,
 /// Minimum acceptable protocol version (anti-rollback floor).
    pub min_supported_version: ProtocolVersion,
 /// Maximum frame size in bytes (`u64` fixed width).
    pub max_frame_bytes: u64,
 /// Maximum concurrent streams (`u64` fixed width).
    pub max_concurrent_streams: u64,
 /// Enabled capability feature names (unknown features are tolerated).
    pub features: BTreeSet<String>,
}

#[cfg(feature = "alloc")]
impl CapabilityManifest {
 /// Computes the deterministic capability intersection between `self` and `peer`.
 ///
 /// Rejects protocol downgrade below either side's `min_supported_version` or
 /// incompatible major versions, and silently drops unknown peer features.
 ///
 /// # Errors
 ///
 /// Returns [`ErrorKind::InvalidInput`] on major version mismatch, downgrade,
 /// or zero negotiated limits.
    pub fn intersect(&self, peer: &Self) -> Result<Self, DomainError> {
        if !self.protocol_version.is_compatible_with(peer.protocol_version) {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "CAPABILITY_MAJOR_MISMATCH",
                "incompatible protocol major version",
            ));
        }
        let negotiated = if self.protocol_version <= peer.protocol_version {
            self.protocol_version
        } else {
            peer.protocol_version
        };
        let floor = if self.min_supported_version >= peer.min_supported_version {
            self.min_supported_version
        } else {
            peer.min_supported_version
        };
        if !negotiated.meets_minimum(floor) {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "CAPABILITY_DOWNGRADE_REJECTED",
                "negotiated protocol version violates minimum anti-rollback floor",
            ));
        }
        let max_frame_bytes = self.max_frame_bytes.min(peer.max_frame_bytes);
        let max_concurrent_streams = self.max_concurrent_streams.min(peer.max_concurrent_streams);
        if max_frame_bytes == 0 || max_concurrent_streams == 0 {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "CAPABILITY_ZERO_LIMIT",
                "negotiated capability limits must be non-zero",
            ));
        }
        let features = self
            .features
            .intersection(&peer.features)
            .cloned()
            .collect();
        Ok(Self {
            protocol_version: negotiated,
            min_supported_version: floor,
            max_frame_bytes,
            max_concurrent_streams,
            features,
        })
    }
}
