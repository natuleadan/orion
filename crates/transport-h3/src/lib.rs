#![doc = include_str!("../README.md")]

pub mod packet;
pub mod qpack;
pub mod qpack_static;
pub mod settings;
#[cfg(feature = "http3")]
pub mod client;
#[cfg(feature = "http3")]
pub mod quic;
#[cfg(feature = "http3")]
pub mod wire;

pub use packet::{
    MIN_INITIAL_DATAGRAM_BYTES, PacketHeader, PacketKind, QUIC_VERSION_1, parse_packet_header,
    validate_initial_packet,
};
pub use qpack::{decode_qpack_static, encode_qpack_static, validate_h3_headers};
pub use qpack_static::{
    QPACK_STATIC_TABLE, find_static_exact, find_static_name, static_entry,
};
pub use settings::{
    H3_SETTING_DATAGRAM, H3_SETTING_EXTENDED_CONNECT, H3_SETTING_MAX_FIELD_SECTION,
    H3_SETTING_QPACK_BLOCKED, H3_SETTING_QPACK_CAPACITY, H3_SETTINGS_FRAME_ID, H3Datagram,
    H3Settings, is_forbidden_h2_frame_type,
};

use std::net::SocketAddr;

use bytes::Bytes;
use http::header::{HeaderName, HeaderValue};
use http::{Response, StatusCode};
use orion_contracts::{DomainError, ErrorKind};

/// UDP bind target for HTTP/3 QUIC listeners.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BindAddressUdp {
    /// Socket bind address.
    pub addr: SocketAddr,
}

/// Bind address enum isolating UDP QUIC endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BindAddress {
    /// UDP socket used by QUIC/HTTP/3.
    Udp(BindAddressUdp),
}

/// Generates canonical `Alt-Svc` advertisement header values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AltSvcConfig {
    /// Advertised UDP port.
    pub port: u16,
    /// Max-age in seconds.
    pub max_age_secs: u32,
}

impl AltSvcConfig {
    /// Formats the `Alt-Svc` header value (`h3=":port"; ma=secs`).
    #[must_use]
    pub fn header_value(self) -> String {
        format!("h3=\":{}\"; ma={}", self.port, self.max_age_secs)
    }

    /// Builds a typed `http::header::HeaderName` / `HeaderValue` pair for `Alt-Svc`.
    ///
    /// # Errors
    /// Returns [`DomainError`] if the formatted value is invalid.
    pub fn to_http_header(self) -> Result<(HeaderName, HeaderValue), DomainError> {
        let val = HeaderValue::from_str(&self.header_value()).map_err(|_e| {
            DomainError::new(
                ErrorKind::InvalidInput,
                "ORION_H3_ALT_SVC",
                "invalid Alt-Svc header value",
            )
        })?;
        Ok((HeaderName::from_static("alt-svc"), val))
    }
}

/// Decision for HTTP/3 `0-RTT` early-data requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EarlyDataDecision {
    /// Idempotent method permitted on `0-RTT`.
    Allowed,
    /// Non-idempotent method rejected with `425 Too Early`.
    RejectTooEarly425,
}

/// QUIC handshake phase for `0-RTT` eligibility checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HandshakePhase {
    /// `0-RTT` early data before handshake completion.
    EarlyData0Rtt,
    /// Full `1-RTT` completed handshake.
    Completed1Rtt,
}

/// Evaluates `0-RTT` eligibility: strictly `GET` and `HEAD` are permitted.
#[must_use]
pub fn evaluate_zero_rtt(method: &str, phase: HandshakePhase) -> EarlyDataDecision {
    if phase == HandshakePhase::Completed1Rtt {
        return EarlyDataDecision::Allowed;
    }
    if method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD") {
        EarlyDataDecision::Allowed
    } else {
        EarlyDataDecision::RejectTooEarly425
    }
}

/// Evaluates `0-RTT` eligibility, returning a boxed HTTP `425 Too Early` response when rejected.
///
/// # Errors
/// Returns a boxed `http::Response<Bytes>` with `StatusCode::TOO_EARLY` (`425`).
pub fn evaluate_zero_rtt_response(
    method: &str,
    phase: HandshakePhase,
) -> Result<(), Box<Response<Bytes>>> {
    if evaluate_zero_rtt(method, phase) == EarlyDataDecision::Allowed {
        return Ok(());
    }
    let resp = Response::builder()
        .status(StatusCode::TOO_EARLY)
        .body(Bytes::from_static(b"too early for non-idempotent 0-RTT"))
        .unwrap_or_else(|_e| Response::new(Bytes::new()));
    Err(Box::new(resp))
}

/// QPACK header section size guard (`431 Request Header Fields Too Large`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QpackGuard {
    /// Maximum allowed decoded header section size in bytes.
    pub max_field_section_size: usize,
}

impl Default for QpackGuard {
    fn default() -> Self {
        Self {
            max_field_section_size: 16 * 1024,
        }
    }
}

impl QpackGuard {
    /// Validates decoded header section byte length against `max_field_section_size`.
    ///
    /// # Errors
    /// Returns [`DomainError`] (`InvalidInput` / `431`) when the limit is exceeded.
    pub fn check_size(self, total_bytes: usize) -> Result<(), DomainError> {
        if total_bytes > self.max_field_section_size {
            Err(DomainError::new(
                ErrorKind::InvalidInput,
                "ORION_H3_QPACK_431",
                "QPACK header section exceeds limit (431)",
            ))
        } else {
            Ok(())
        }
    }

    /// Decodes a length-prefixed header block (`[name_len, name..., val_len, val...]`) while
    /// enforcing `max_field_section_size`, returning boxed HTTP `431` on overflow.
    ///
    /// # Errors
    /// Returns a boxed `http::Response<Bytes>` (`431` or `400`).
    pub fn decode_and_check_headers(
        self,
        block: &[u8],
    ) -> Result<Vec<(String, String)>, Box<Response<Bytes>>> {
        if self.check_size(block.len()).is_err() {
            return Err(Box::new(
                Response::builder()
                    .status(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE)
                    .body(Bytes::from_static(b"QPACK header section exceeds limit"))
                    .unwrap_or_else(|_e| Response::new(Bytes::new())),
            ));
        }
        let mut out = Vec::new();
        let mut pos = 0_usize;
        while pos < block.len() {
            let (nlen_u64, used1) =
                decode_quic_varint(&block[pos..]).map_err(|_e| Box::new(bad_req()))?;
            pos += used1;
            let nlen = usize::try_from(nlen_u64).map_err(|_e| Box::new(bad_req()))?;
            if pos.saturating_add(nlen) > block.len() {
                return Err(Box::new(bad_req()));
            }
            let name = core::str::from_utf8(&block[pos..pos + nlen])
                .map_err(|_e| Box::new(bad_req()))?
                .to_owned();
            pos += nlen;

            let (vlen_u64, used2) =
                decode_quic_varint(&block[pos..]).map_err(|_e| Box::new(bad_req()))?;
            pos += used2;
            let vlen = usize::try_from(vlen_u64).map_err(|_e| Box::new(bad_req()))?;
            if pos.saturating_add(vlen) > block.len() {
                return Err(Box::new(bad_req()));
            }
            let val = core::str::from_utf8(&block[pos..pos + vlen])
                .map_err(|_e| Box::new(bad_req()))?
                .to_owned();
            pos += vlen;
            out.push((name, val));
        }
        Ok(out)
    }
}

fn bad_req() -> Response<Bytes> {
    Response::builder()
        .status(StatusCode::BAD_REQUEST)
        .body(Bytes::from_static(b"malformed QPACK header block"))
        .unwrap_or_else(|_e| Response::new(Bytes::new()))
}

/// QUIC peer address migration policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[expect(clippy::exhaustive_enums, reason = "binary QUIC migration policy")]
pub enum MigrationPolicy {
    /// Allow validated peer address migration.
    #[default]
    Allow,
    /// Reject peer address migration.
    Deny,
}

/// Tracks QUIC connection ID, peer migration, idle timeout, and graceful `GOAWAY` stream drain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuicConnectionState {
    connection_id: u64,
    peer_addr: SocketAddr,
    migration_count: u32,
    migration_policy: MigrationPolicy,
    idle_timeout_ms: u64,
    last_activity_ms: u64,
    goaway_last_stream_id: Option<u64>,
    active_streams: u32,
}

impl QuicConnectionState {
    /// Creates a new QUIC connection state for an initial peer address.
    #[must_use]
    pub const fn new(peer_addr: SocketAddr) -> Self {
        Self {
            connection_id: 1,
            peer_addr,
            migration_count: 0,
            migration_policy: MigrationPolicy::Allow,
            idle_timeout_ms: 30_000,
            last_activity_ms: 0,
            goaway_last_stream_id: None,
            active_streams: 0,
        }
    }

    /// Sets the QUIC connection identifier.
    #[must_use]
    pub const fn with_connection_id(mut self, connection_id: u64) -> Self {
        self.connection_id = connection_id;
        self
    }

    /// Sets the [`MigrationPolicy`].
    #[must_use]
    pub const fn with_migration_policy(mut self, policy: MigrationPolicy) -> Self {
        self.migration_policy = policy;
        self
    }

    /// Sets the idle timeout in milliseconds.
    #[must_use]
    pub const fn with_idle_timeout_ms(mut self, idle_timeout_ms: u64) -> Self {
        self.idle_timeout_ms = idle_timeout_ms;
        self
    }

    /// Returns the QUIC connection identifier.
    #[must_use]
    pub const fn connection_id(&self) -> u64 {
        self.connection_id
    }

    /// Records stream/packet activity at `now_ms`.
    pub const fn touch(&mut self, now_ms: u64) {
        self.last_activity_ms = now_ms;
    }

    /// Returns `true` when `now_ms - last_activity_ms >= idle_timeout_ms`.
    #[must_use]
    pub const fn is_idle_expired(&self, now_ms: u64) -> bool {
        self.idle_timeout_ms > 0
            && now_ms.saturating_sub(self.last_activity_ms) >= self.idle_timeout_ms
    }

    /// Updates the peer address on validated QUIC path migration when allowed.
    pub fn migrate_peer(&mut self, new_peer: SocketAddr) {
        if self.migration_policy == MigrationPolicy::Allow && new_peer != self.peer_addr {
            self.peer_addr = new_peer;
            self.migration_count = self.migration_count.saturating_add(1);
        }
    }

    /// Attempts peer address migration, returning `Forbidden` when [`MigrationPolicy::Deny`] is active.
    ///
    /// # Errors
    /// Returns [`DomainError`] (`Forbidden`) if migration is denied.
    pub fn try_migrate_peer(&mut self, new_peer: SocketAddr) -> Result<(), DomainError> {
        if self.migration_policy == MigrationPolicy::Deny {
            return Err(DomainError::new(
                ErrorKind::Forbidden,
                "ORION_H3_MIGRATION_DENIED",
                "QUIC peer migration is disabled",
            ));
        }
        self.migrate_peer(new_peer);
        Ok(())
    }

    /// Returns the active peer address.
    #[must_use]
    pub const fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    /// Returns the number of peer address migrations observed.
    #[must_use]
    pub const fn migration_count(&self) -> u32 {
        self.migration_count
    }

    /// Initiates graceful `GOAWAY` drain, rejecting new streams above `last_stream_id`.
    pub const fn initiate_goaway(&mut self, last_stream_id: u64) {
        self.goaway_last_stream_id = Some(last_stream_id);
    }

    /// Initiates `GOAWAY` drain and emits the encoded HTTP/3 `GOAWAY` frame (`0x07`).
    ///
    /// # Errors
    /// Returns [`DomainError`] (`Timeout`) if `elapsed_ms >= timeout_ms` while streams remain active.
    pub fn drain(
        &mut self,
        last_stream_id: u64,
        timeout_ms: u64,
        elapsed_ms: u64,
    ) -> Result<Vec<u8>, DomainError> {
        self.initiate_goaway(last_stream_id);
        if self.active_streams > 0 && elapsed_ms >= timeout_ms {
            return Err(DomainError::new(
                ErrorKind::Timeout,
                "ORION_H3_DRAIN_TIMEOUT",
                "HTTP/3 GOAWAY drain timed out with active streams",
            ));
        }
        encode_goaway_frame(last_stream_id)
    }

    /// Attempts to accept a new HTTP/3 stream ID under `GOAWAY` drain rules.
    ///
    /// # Errors
    /// Returns [`DomainError`] if `GOAWAY` was sent and `stream_id > last_stream_id`.
    pub fn accept_stream(&mut self, stream_id: u64) -> Result<(), DomainError> {
        if let Some(limit) = self.goaway_last_stream_id
            && stream_id > limit
        {
            return Err(DomainError::new(
                ErrorKind::Unavailable,
                "ORION_H3_GOAWAY",
                "stream rejected after GOAWAY",
            ));
        }
        self.active_streams = self.active_streams.saturating_add(1);
        Ok(())
    }

    /// Marks an active stream as finished during drain.
    pub const fn finish_stream(&mut self) {
        self.active_streams = self.active_streams.saturating_sub(1);
    }

    /// Returns `true` when `GOAWAY` has been issued and zero active streams remain.
    #[must_use]
    pub const fn is_drained(&self) -> bool {
        self.goaway_last_stream_id.is_some() && self.active_streams == 0
    }
}

/// Encodes a QUIC/HTTP/3 variable-length integer (RFC 9000 Section 16).
///
/// # Errors
/// Returns [`DomainError`] if `val > 2^62 - 1`.
pub fn encode_quic_varint(val: u64, out: &mut Vec<u8>) -> Result<(), DomainError> {
    if val < 64 {
        out.push(u8::try_from(val).unwrap_or(0));
    } else if val < 16_384 {
        let enc = u16::try_from(val).unwrap_or(0) | 0x4000;
        out.extend_from_slice(&enc.to_be_bytes());
    } else if val < 1_073_741_824 {
        let enc = u32::try_from(val).unwrap_or(0) | 0x8000_0000;
        out.extend_from_slice(&enc.to_be_bytes());
    } else if val < (1_u64 << 62) {
        let enc = val | (0b11_u64 << 62);
        out.extend_from_slice(&enc.to_be_bytes());
    } else {
        return Err(DomainError::new(
            ErrorKind::InvalidInput,
            "ORION_H3_VARINT_OVERFLOW",
            "QUIC varint exceeds 62-bit range",
        ));
    }
    Ok(())
}

/// Encodes an HTTP/3 `GOAWAY` frame (`type = 0x07`, payload = `last_stream_id` varint).
///
/// # Errors
/// Returns [`DomainError`] if `last_stream_id` exceeds 62 bits.
pub fn encode_goaway_frame(last_stream_id: u64) -> Result<Vec<u8>, DomainError> {
    let mut payload = Vec::new();
    encode_quic_varint(last_stream_id, &mut payload)?;
    let mut frame = Vec::with_capacity(2 + payload.len());
    encode_quic_varint(0x07, &mut frame)?;
    encode_quic_varint(u64::try_from(payload.len()).unwrap_or(0), &mut frame)?;
    frame.extend_from_slice(&payload);
    Ok(frame)
}

/// Decodes a QUIC/HTTP/3 variable-length integer (RFC 9000 Section 16).
///
/// # Errors
/// Returns [`DomainError`] if the input is truncated.
pub fn decode_quic_varint(input: &[u8]) -> Result<(u64, usize), DomainError> {
    let Some(&first) = input.first() else {
        return Err(DomainError::new(
            ErrorKind::InvalidInput,
            "ORION_H3_VARINT_EOF",
            "empty QUIC varint",
        ));
    };
    let len = 1_usize << (first >> 6);
    if input.len() < len {
        return Err(DomainError::new(
            ErrorKind::InvalidInput,
            "ORION_H3_VARINT_TRUNCATED",
            "truncated QUIC varint",
        ));
    }
    let mut val = u64::from(first & 0x3f);
    for &byte in &input[1..len] {
        val = (val << 8) | u64::from(byte);
    }
    Ok((val, len))
}

/// Shared offline fuzzing entrypoint for HTTP/3 frame headers, varints, `0-RTT`, QPACK, and QUIC packets.
pub fn fuzz_parse_h3(data: &[u8]) {
    if let Ok((frame_type, used)) = decode_quic_varint(data)
        && let Ok((payload_len, _)) = decode_quic_varint(&data[used..])
    {
        let _ = QpackGuard::default().check_size(usize::try_from(payload_len).unwrap_or(usize::MAX));
        let method = if frame_type % 2 == 0 { "GET" } else { "POST" };
        let _ = evaluate_zero_rtt_response(method, HandshakePhase::EarlyData0Rtt);
    }
    let _ = QpackGuard::default().decode_and_check_headers(data);
    let _ = H3Settings::decode_payload(data);
    let _ = H3Datagram::unpack(data);
    let _ = decode_qpack_static(data, QpackGuard::default().max_field_section_size);
    let _ = parse_packet_header(data);
}
