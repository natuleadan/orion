//! Portable wire [`Envelope`], 17 canonical statuses (`0..=16`), and 64-bit replay bitmap.

use orion_contracts::{Priority, ProtocolVersion, WireFlags};

use crate::error::WireError;

/// Closed wire frame classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "closed 6-variant wire frame class")]
pub enum FrameClass {
    /// Unary request.
    Request = 0,
    /// Unary response.
    Response = 1,
    /// Streaming payload chunk.
    StreamChunk = 2,
    /// End of stream.
    StreamEnd = 3,
    /// Cancellation signal.
    Cancel = 4,
    /// Liveness heartbeat.
    Heartbeat = 5,
}

impl FrameClass {
    const fn to_u8(self) -> u8 {
        match self {
            Self::Request => 0,
            Self::Response => 1,
            Self::StreamChunk => 2,
            Self::StreamEnd => 3,
            Self::Cancel => 4,
            Self::Heartbeat => 5,
        }
    }

    const fn from_u8(raw: u8) -> Result<Self, WireError> {
        match raw {
            0 => Ok(Self::Request),
            1 => Ok(Self::Response),
            2 => Ok(Self::StreamChunk),
            3 => Ok(Self::StreamEnd),
            4 => Ok(Self::Cancel),
            5 => Ok(Self::Heartbeat),
            _ => Err(WireError::InvalidWireType),
        }
    }
}

/// 17 canonical status codes (`0..=16`) matching standard RPC/gRPC semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
#[repr(u8)]
pub enum WireStatus {
    /// `0` `Ok`.
    Ok = 0,
    /// `1` `Cancelled`.
    Cancelled = 1,
    /// `2` `Unknown`.
    Unknown = 2,
    /// `3` `InvalidArgument`.
    InvalidArgument = 3,
    /// `4` `DeadlineExceeded`.
    DeadlineExceeded = 4,
    /// `5` `NotFound`.
    NotFound = 5,
    /// `6` `AlreadyExists`.
    AlreadyExists = 6,
    /// `7` `PermissionDenied`.
    PermissionDenied = 7,
    /// `8` `ResourceExhausted`.
    ResourceExhausted = 8,
    /// `9` `FailedPrecondition`.
    FailedPrecondition = 9,
    /// `10` `Aborted`.
    Aborted = 10,
    /// `11` `OutOfRange`.
    OutOfRange = 11,
    /// `12` `Unimplemented`.
    Unimplemented = 12,
    /// `13` `Internal`.
    Internal = 13,
    /// `14` `Unavailable`.
    Unavailable = 14,
    /// `15` `DataLoss`.
    DataLoss = 15,
    /// `16` `Unauthenticated`.
    Unauthenticated = 16,
}

impl WireStatus {
    /// Encodes the status as `u8` (`0..=16`).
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

    /// Decodes a status byte (`0..=16`).
    ///
    /// # Errors
    ///
    /// Returns [`WireError::InvalidWireType`] if `raw > 16`.
    pub const fn from_u8(raw: u8) -> Result<Self, WireError> {
        match raw {
            0 => Ok(Self::Ok),
            1 => Ok(Self::Cancelled),
            2 => Ok(Self::Unknown),
            3 => Ok(Self::InvalidArgument),
            4 => Ok(Self::DeadlineExceeded),
            5 => Ok(Self::NotFound),
            6 => Ok(Self::AlreadyExists),
            7 => Ok(Self::PermissionDenied),
            8 => Ok(Self::ResourceExhausted),
            9 => Ok(Self::FailedPrecondition),
            10 => Ok(Self::Aborted),
            11 => Ok(Self::OutOfRange),
            12 => Ok(Self::Unimplemented),
            13 => Ok(Self::Internal),
            14 => Ok(Self::Unavailable),
            15 => Ok(Self::DataLoss),
            16 => Ok(Self::Unauthenticated),
            _ => Err(WireError::InvalidWireType),
        }
    }
}

/// Fixed 30-byte portable wire header + borrowed payload slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Envelope<'a> {
    /// Wire format version (`1`).
    pub version: u8,
    /// Frame classification.
    pub class: FrameClass,
    /// 2-bit scheduling priority (`Emergency` preemption).
    pub priority: Priority,
    /// Canonical status (`0..=16`).
    pub status: WireStatus,
    /// Correlation / sequence identifier for replay and multiplexing.
    pub correlation_id: u64,
    /// Target service ID.
    pub service_id: u32,
    /// Target method ID.
    pub method_id: u32,
    /// Relative deadline in milliseconds.
    pub deadline_ms: u32,
    /// Peer semantic protocol version for anti-rollback checks.
    pub proto_version: ProtocolVersion,
    /// Borrowed payload bytes.
    pub payload: &'a [u8],
}

impl<'a> Envelope<'a> {
    /// Fixed binary header size in bytes.
    pub const HEADER_LEN: usize = 30;
    /// Supported envelope version.
    pub const VERSION_1: u8 = 1;

    /// Encodes the envelope into caller buffer `out`, returning total bytes written.
    ///
    /// # Errors
    ///
    /// Returns [`WireError::BufferTooSmall`] if `out` is too small.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, WireError> {
        let total = Self::HEADER_LEN + self.payload.len();
        if out.len() < total {
            return Err(WireError::BufferTooSmall {
                required: total,
                available: out.len(),
            });
        }
        out[0] = self.version;
        out[1] = self.class.to_u8();
        out[2] = WireFlags::new(self.priority, 0).raw();
        out[3] = self.status.as_u8();
        out[4..12].copy_from_slice(&self.correlation_id.to_le_bytes());
        out[12..16].copy_from_slice(&self.service_id.to_le_bytes());
        out[16..20].copy_from_slice(&self.method_id.to_le_bytes());
        out[20..24].copy_from_slice(&self.deadline_ms.to_le_bytes());
        out[24..30].copy_from_slice(&self.proto_version.to_le_bytes());
        out[30..30 + self.payload.len()].copy_from_slice(self.payload);
        Ok(30 + self.payload.len())
    }

    /// Returns `true` when `now_ms - sent_ms >= deadline_ms` (`stale-drop`).
    ///
    /// A `deadline_ms` of `0` means no deadline and never goes stale.
    pub fn is_stale(&self, now_ms: u64, sent_ms: u64) -> bool {
        if self.deadline_ms == 0 {
            return false;
        }
        now_ms.saturating_sub(sent_ms) >= u64::from(self.deadline_ms)
    }

    /// Decodes an [`Envelope`] zero-copy from `buf`, enforcing `min_proto` anti-rollback.
    ///
    /// # Errors
    ///
    /// Returns [`WireError`] on truncation, unsupported version, or anti-rollback violation.
    pub fn decode(buf: &'a [u8], min_proto: ProtocolVersion) -> Result<Self, WireError> {
        if buf.len() < 30 {
            return Err(WireError::Truncated);
        }
        if buf[0] != Self::VERSION_1 {
            return Err(WireError::UnsupportedVersion(buf[0]));
        }
        let class = FrameClass::from_u8(buf[1])?;
        let flags = WireFlags::from_raw(buf[2]);
        let status = WireStatus::from_u8(buf[3])?;
        let correlation_id = u64::from_le_bytes([
            buf[4], buf[5], buf[6], buf[7], buf[8], buf[9], buf[10], buf[11],
        ]);
        let service_id = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]);
        let method_id = u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]);
        let deadline_ms = u32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]);
        let proto_version = ProtocolVersion::from_le_bytes([
            buf[24], buf[25], buf[26], buf[27], buf[28], buf[29],
        ]);
        if !proto_version.meets_minimum(min_proto) {
            return Err(WireError::AntiRollbackRejected);
        }
        Ok(Self {
            version: buf[0],
            class,
            priority: flags.priority(),
            status,
            correlation_id,
            service_id,
            method_id,
            deadline_ms,
            proto_version,
            payload: &buf[30..],
        })
    }
}

/// 64-bit sliding bitmap anti-replay window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ReplayWindow64 {
    highest_seq: u64,
    bitmap: u64,
    initialized: bool,
}

impl ReplayWindow64 {
    /// Creates an empty [`ReplayWindow64`].
    pub const fn new() -> Self {
        Self {
            highest_seq: 0,
            bitmap: 0,
            initialized: false,
        }
    }

    /// Accepts `seq` if unseen and within the 64-packet sliding window; rejects duplicates/old packets.
    /// Sequence `0` is reserved and always rejected as required by the portable envelope contract.
    ///
    /// # Errors
    ///
    /// Returns [`WireError::ReplayDetected`] on `0`, duplicate, or too-old sequence numbers.
    pub const fn check_and_record(&mut self, seq: u64) -> Result<(), WireError> {
        if seq == 0 {
            return Err(WireError::ReplayDetected);
        }
        if !self.initialized {
            self.initialized = true;
            self.highest_seq = seq;
            self.bitmap = 1;
            return Ok(());
        }
        if seq > self.highest_seq {
            let shift = seq - self.highest_seq;
            self.bitmap = if shift >= 64 {
                1
            } else {
                (self.bitmap << shift) | 1
            };
            self.highest_seq = seq;
            return Ok(());
        }
        let diff = self.highest_seq - seq;
        if diff >= 64 {
            return Err(WireError::ReplayDetected);
        }
        let bit = 1_u64 << diff;
        if (self.bitmap & bit) != 0 {
            return Err(WireError::ReplayDetected);
        }
        self.bitmap |= bit;
        Ok(())
    }
}
