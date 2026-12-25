//! Portable wire [`Envelope`], 17 canonical statuses (`0..=16`), and bounded metadata.

use orion_contracts::{MonotonicClockPort, Priority, ProtocolVersion, WireFlags};

use crate::codec::{append_crc16, append_crc32c, verify_crc16, verify_crc32c};
use crate::error::WireError;
use crate::replay::ReplayWindow64;

/// Maximum metadata entries encoded in a wire metadata block.
/// Caller-chosen metadata ceilings for envelope encode/decode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetadataLimits {
    /// Maximum metadata entries accepted.
    pub max_entries: usize,
    /// Maximum metadata section bytes accepted.
    pub max_bytes: usize,
}

impl Default for MetadataLimits { fn default() -> Self { Self { max_entries: MAX_METADATA_ENTRIES, max_bytes: MAX_METADATA_BYTES } } }

/// Maximum metadata entries encoded in a wire metadata block.
pub const MAX_METADATA_ENTRIES: usize = 16;
/// Maximum total encoded bytes for a wire metadata block.
pub const MAX_METADATA_BYTES: usize = 256;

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

/// Fixed 34-byte portable wire header + borrowed payload slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Envelope<'a> {
 /// Wire format version (`1`).
    pub version: u8,
 /// Frame classification.
    pub class: FrameClass,
 /// 2-bit scheduling priority (`Emergency` preemption).
    pub priority: Priority,
 /// Upper 6 flag bits preserved alongside `priority` in `WireFlags`.
    pub extra_flags: u8,
 /// Canonical status (`0..=16`).
    pub status: WireStatus,
 /// Correlation / sequence identifier for replay and multiplexing.
    pub correlation_id: u64,
 /// Target service ID.
    pub service_id: u32,
 /// Target method ID.
    pub method_id: u32,
 /// Relative deadline in milliseconds (`u64`).
    pub deadline_ms: u64,
 /// Peer semantic protocol version for anti-rollback checks.
    pub proto_version: ProtocolVersion,
 /// Borrowed payload bytes.
    pub payload: &'a [u8],
}

impl<'a> Envelope<'a> {
 /// Fixed binary header size in bytes.
    pub const HEADER_LEN: usize = 34;
 /// Supported envelope version.
    pub const VERSION_1: u8 = 1;

 /// Returns the composed [`WireFlags`] byte (`priority` + `extra_flags` upper bits).
    pub const fn wire_flags(&self) -> WireFlags {
        WireFlags::new(self.priority, self.extra_flags & !0b11)
    }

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
        out[2] = self.wire_flags().raw();
        out[3] = self.status.as_u8();
        out[4..12].copy_from_slice(&self.correlation_id.to_le_bytes());
        out[12..16].copy_from_slice(&self.service_id.to_le_bytes());
        out[16..20].copy_from_slice(&self.method_id.to_le_bytes());
        out[20..28].copy_from_slice(&self.deadline_ms.to_le_bytes());
        out[28..34].copy_from_slice(&self.proto_version.to_le_bytes());
        out[34..total].copy_from_slice(self.payload);
        Ok(total)
    }

 /// Encodes the envelope with a trailing 4-byte CRC-32C checksum.
 ///
 /// # Errors
 ///
 /// Returns [`WireError::BufferTooSmall`] if `out` lacks header + payload + 4 CRC bytes.
    pub fn encode_framed_crc32c(&self, out: &mut [u8]) -> Result<usize, WireError> {
        let len = self.encode(out)?;
        append_crc32c(out, len)
    }

 /// Encodes the envelope with a trailing 2-byte CRC-16/CCITT checksum.
 ///
 /// # Errors
 ///
 /// Returns [`WireError::BufferTooSmall`] if `out` lacks header + payload + 2 CRC bytes.
    pub fn encode_framed_crc16(&self, out: &mut [u8]) -> Result<usize, WireError> {
        let len = self.encode(out)?;
        append_crc16(out, len)
    }

 /// Encodes and appends a 32-byte `HMAC-SHA256` authentication tag.
 ///
 /// # Errors
 ///
 /// Returns [`WireError::BufferTooSmall`] if `out` lacks 32 trailing tag bytes.
    #[cfg(feature = "hmac")]
    pub fn encode_authenticated(
        &self,
        key: &[u8; 32],
        out: &mut [u8],
    ) -> Result<usize, WireError> {
        let len = self.encode(out)?;
        let total = len.saturating_add(32);
        if out.len() < total {
            return Err(WireError::BufferTooSmall {
                required: total,
                available: out.len(),
            });
        }
        let tag = crate::codec::frame_hmac(key, &out[..len]);
        out[len..total].copy_from_slice(&tag);
        Ok(total)
    }

 /// Returns `true` when `now_ms - sent_ms >= deadline_ms` (`stale-drop`).
 ///
 /// A `deadline_ms` of `0` means no deadline and never goes stale.
    pub const fn is_stale(&self, now_ms: u64, sent_ms: u64) -> bool {
        if self.deadline_ms == 0 {
            return false;
        }
        now_ms.saturating_sub(sent_ms) >= self.deadline_ms
    }

 /// Evaluates staleness using an injected [`MonotonicClockPort`].
    pub fn is_stale_with_clock(&self, clock: &dyn MonotonicClockPort, sent_ms: u64) -> bool {
        self.is_stale(clock.now_ms(), sent_ms)
    }

 /// Decodes an [`Envelope`] zero-copy from `buf`, enforcing `min_proto` anti-rollback.
 ///
 /// # Errors
 ///
 /// Returns [`WireError`] on truncation, unsupported version, or anti-rollback violation.
    pub fn decode(buf: &'a [u8], min_proto: ProtocolVersion) -> Result<Self, WireError> {
        if buf.len() < Self::HEADER_LEN {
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
        let deadline_ms = u64::from_le_bytes([
            buf[20], buf[21], buf[22], buf[23], buf[24], buf[25], buf[26], buf[27],
        ]);
        let proto_version = ProtocolVersion::from_le_bytes([
            buf[28], buf[29], buf[30], buf[31], buf[32], buf[33],
        ]);
        if !proto_version.meets_minimum(min_proto) {
            return Err(WireError::AntiRollbackRejected);
        }
        Ok(Self {
            version: buf[0],
            class,
            priority: flags.priority(),
            extra_flags: flags.raw() & !0b11,
            status,
            correlation_id,
            service_id,
            method_id,
            deadline_ms,
            proto_version,
            payload: &buf[Self::HEADER_LEN..],
        })
    }

 /// Verifies trailing CRC-32C and decodes an [`Envelope`].
 ///
 /// # Errors
 ///
 /// Returns [`WireError::CrcMismatch`] or [`Envelope::decode`] errors.
    pub fn decode_framed_crc32c(
        buf: &'a [u8],
        min_proto: ProtocolVersion,
    ) -> Result<Self, WireError> {
        let inner = verify_crc32c(buf)?;
        Self::decode(inner, min_proto)
    }

 /// Verifies trailing CRC-16/CCITT and decodes an [`Envelope`].
 ///
 /// # Errors
 ///
 /// Returns [`WireError::CrcMismatch`] or [`Envelope::decode`] errors.
    pub fn decode_framed_crc16(
        buf: &'a [u8],
        min_proto: ProtocolVersion,
    ) -> Result<Self, WireError> {
        let inner = verify_crc16(buf)?;
        Self::decode(inner, min_proto)
    }

 /// Decodes an [`Envelope`] and enforces 64-bit sliding anti-replay on `correlation_id`.
 ///
 /// # Errors
 ///
 /// Returns [`WireError::ReplayDetected`] or [`WireError::RotationRequired`] on replay/exhaustion.
    pub fn decode_with_replay(
        buf: &'a [u8],
        min_proto: ProtocolVersion,
        replay: &mut ReplayWindow64,
    ) -> Result<Self, WireError> {
        let env = Self::decode(buf, min_proto)?;
        replay.check_and_record(env.correlation_id)?;
        Ok(env)
    }

 /// Verifies trailing `HMAC-SHA256`, decodes the [`Envelope`], and enforces anti-replay.
 ///
 /// # Errors
 ///
 /// Returns [`WireError::HmacMismatch`], [`WireError::ReplayDetected`], or decode errors.
    #[cfg(feature = "hmac")]
    pub fn decode_authenticated(
        buf: &'a [u8],
        key: &[u8; 32],
        min_proto: ProtocolVersion,
        replay: &mut ReplayWindow64,
    ) -> Result<Self, WireError> {
        if buf.len() < Self::HEADER_LEN + 32 {
            return Err(WireError::Truncated);
        }
        let split = buf.len() - 32;
        let mut tag = [0_u8; 32];
        tag.copy_from_slice(&buf[split..]);
        crate::codec::verify_frame_hmac(key, &buf[..split], &tag)?;
        Self::decode_with_replay(&buf[..split], min_proto, replay)
    }
}

/// Encodes bounded `(key, value)` UTF-8 metadata pairs (`<= 16` entries, `<= 256` bytes).
///
/// # Errors
///
/// Returns [`WireError::MetadataTooLarge`] or [`WireError::BufferTooSmall`].
pub fn encode_bounded_metadata(
    entries: &[(&str, &str)],
    out: &mut [u8],
) -> Result<usize, WireError> {
    encode_bounded_metadata_with_limits(entries, out, &MetadataLimits::default())
}

/// Encodes bounded metadata under explicit ceilings.
///
/// # Errors
///
/// Returns [`WireError::MetadataTooLarge`] or [`WireError::BufferTooSmall`].
pub fn encode_bounded_metadata_with_limits(
    entries: &[(&str, &str)],
    out: &mut [u8],
    limits: &MetadataLimits,
) -> Result<usize, WireError> {
    if entries.len() > limits.max_entries || out.is_empty() {
        return Err(if entries.len() > limits.max_entries {
            WireError::MetadataTooLarge
        } else {
            WireError::BufferTooSmall {
                required: 1,
                available: 0,
            }
        });
    }
    let mut pos = 1_usize;
    out[0] = u8::try_from(entries.len()).unwrap_or(u8::MAX);
    for (k, v) in entries {
        let kb = k.as_bytes();
        let vb = v.as_bytes();
        let needed = 2_usize.saturating_add(kb.len()).saturating_add(vb.len());
        if kb.len() > usize::from(u8::MAX)
            || vb.len() > usize::from(u8::MAX)
            || pos.saturating_add(needed) > limits.max_bytes
        {
            return Err(WireError::MetadataTooLarge);
        }
        if pos.saturating_add(needed) > out.len() {
            return Err(WireError::BufferTooSmall {
                required: pos + needed,
                available: out.len(),
            });
        }
        out[pos] = u8::try_from(kb.len()).unwrap_or(u8::MAX);
        out[pos + 1] = u8::try_from(vb.len()).unwrap_or(u8::MAX);
        pos += 2;
        out[pos..pos + kb.len()].copy_from_slice(kb);
        pos += kb.len();
        out[pos..pos + vb.len()].copy_from_slice(vb);
        pos += vb.len();
    }
    Ok(pos)
}

/// Validates and counts entries in a bounded metadata block (`<= 16` entries, `<= 256` bytes).
///
/// # Errors
///
/// Returns [`WireError::MetadataTooLarge`], [`WireError::Truncated`], or [`WireError::InvalidUtf8`].
pub fn validate_bounded_metadata(buf: &[u8]) -> Result<usize, WireError> {
    validate_bounded_metadata_with_limits(buf, &MetadataLimits::default())
}

/// Validates and counts entries under explicit ceilings.
///
/// # Errors
///
/// Returns [`WireError::MetadataTooLarge`], [`WireError::Truncated`], or [`WireError::InvalidUtf8`].
pub fn validate_bounded_metadata_with_limits(buf: &[u8], limits: &MetadataLimits) -> Result<usize, WireError> {
    if buf.len() > limits.max_bytes {
        return Err(WireError::MetadataTooLarge);
    }
    let Some(&count) = buf.first() else {
        return Err(WireError::Truncated);
    };
    let n = usize::from(count);
    if n > limits.max_entries {
        return Err(WireError::MetadataTooLarge);
    }
    let mut pos = 1_usize;
    for _ in 0..n {
        if pos + 2 > buf.len() {
            return Err(WireError::Truncated);
        }
        let klen = usize::from(buf[pos]);
        let vlen = usize::from(buf[pos + 1]);
        pos += 2;
        if pos + klen + vlen > buf.len() {
            return Err(WireError::Truncated);
        }
        let _ = core::str::from_utf8(&buf[pos..pos + klen]).map_err(|_e| WireError::InvalidUtf8)?;
        pos += klen;
        let _ = core::str::from_utf8(&buf[pos..pos + vlen]).map_err(|_e| WireError::InvalidUtf8)?;
        pos += vlen;
    }
    Ok(n)
}
