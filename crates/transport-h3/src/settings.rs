//! HTTP/3 `SETTINGS` wire codec, forbidden HTTP/2 frame checks, and RFC 9297 datagram helpers.

use std::collections::BTreeSet;

use orion_contracts::{DomainError, ErrorKind};

use crate::{decode_quic_varint, encode_quic_varint};

/// Wire frame type ID for HTTP/3 `SETTINGS` (`0x04`).
pub const H3_SETTINGS_FRAME_ID: u64 = 0x04;
/// Setting ID for maximum field section size (`0x06`).
pub const H3_SETTING_MAX_FIELD_SECTION: u64 = 0x06;
/// Setting ID for QPACK dynamic table capacity (`0x01`).
pub const H3_SETTING_QPACK_CAPACITY: u64 = 0x01;
/// Setting ID for QPACK blocked streams (`0x07`).
pub const H3_SETTING_QPACK_BLOCKED: u64 = 0x07;
/// Setting ID for Extended `CONNECT` support (`0x08`).
pub const H3_SETTING_EXTENDED_CONNECT: u64 = 0x08;
/// Setting ID for HTTP/3 datagrams (`0x33`).
pub const H3_SETTING_DATAGRAM: u64 = 0x33;

/// Parsed HTTP/3 connection settings carried on the control stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct H3Settings {
    /// Maximum header-block size in bytes (`0x06`), or `None` when unbounded.
    pub max_field_section_size: Option<u64>,
    /// QPACK dynamic table capacity (`0x01`).
    pub qpack_max_table_capacity: u64,
    /// QPACK maximum blocked streams (`0x07`).
    pub qpack_blocked_streams: u64,
    /// Whether HTTP/3 datagrams are enabled (`0x33`).
    pub h3_datagram: bool,
    /// Whether Extended `CONNECT` is enabled (`0x08`).
    pub enable_connect_protocol: bool,
}

impl H3Settings {
    /// Serializes non-default parameters into a complete HTTP/3 `SETTINGS` frame.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if any parameter overflows the 62-bit QUIC varint bound.
    pub fn encode_frame(&self) -> Result<Vec<u8>, DomainError> {
        let mut body = Vec::new();
        if let Some(limit) = self.max_field_section_size {
            encode_quic_varint(H3_SETTING_MAX_FIELD_SECTION, &mut body)?;
            encode_quic_varint(limit, &mut body)?;
        }
        if self.qpack_max_table_capacity > 0 {
            encode_quic_varint(H3_SETTING_QPACK_CAPACITY, &mut body)?;
            encode_quic_varint(self.qpack_max_table_capacity, &mut body)?;
        }
        if self.qpack_blocked_streams > 0 {
            encode_quic_varint(H3_SETTING_QPACK_BLOCKED, &mut body)?;
            encode_quic_varint(self.qpack_blocked_streams, &mut body)?;
        }
        if self.h3_datagram {
            encode_quic_varint(H3_SETTING_DATAGRAM, &mut body)?;
            encode_quic_varint(1, &mut body)?;
        }
        if self.enable_connect_protocol {
            encode_quic_varint(H3_SETTING_EXTENDED_CONNECT, &mut body)?;
            encode_quic_varint(1, &mut body)?;
        }

        let mut frame = Vec::with_capacity(2 + body.len());
        encode_quic_varint(H3_SETTINGS_FRAME_ID, &mut frame)?;
        encode_quic_varint(u64::try_from(body.len()).unwrap_or(0), &mut frame)?;
        frame.extend_from_slice(&body);
        Ok(frame)
    }

    /// Parses the body of an HTTP/3 `SETTINGS` frame (excluding frame type and length).
    ///
    /// Rejects HTTP/2-reserved IDs (`0x02..=0x05`), duplicate IDs, and non-binary boolean flags,
    /// while skipping unknown/GREASE entries.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] on truncated varints, duplicate IDs, forbidden HTTP/2 IDs,
    /// or out-of-range boolean flags.
    pub fn decode_payload(payload: &[u8]) -> Result<Self, DomainError> {
        let mut out = Self::default();
        let mut seen = BTreeSet::new();
        let mut cursor = 0_usize;

        while cursor < payload.len() {
            let (id, n_id) = decode_quic_varint(&payload[cursor..])?;
            cursor += n_id;
            let (val, n_val) = decode_quic_varint(&payload[cursor..])?;
            cursor += n_val;

            if matches!(id, 0x02..=0x05) {
                return Err(DomainError::new(
                    ErrorKind::InvalidInput,
                    "ORION_H3_SETTINGS_H2_RESERVED",
                    "reserved HTTP/2 setting identifier in HTTP/3 SETTINGS",
                ));
            }
            if !seen.insert(id) {
                return Err(DomainError::new(
                    ErrorKind::InvalidInput,
                    "ORION_H3_SETTINGS_DUPLICATE",
                    "duplicate setting identifier in HTTP/3 SETTINGS",
                ));
            }

            match id {
                H3_SETTING_MAX_FIELD_SECTION => out.max_field_section_size = Some(val),
                H3_SETTING_QPACK_CAPACITY => out.qpack_max_table_capacity = val,
                H3_SETTING_QPACK_BLOCKED => out.qpack_blocked_streams = val,
                H3_SETTING_DATAGRAM => out.h3_datagram = parse_flag(val)?,
                H3_SETTING_EXTENDED_CONNECT => out.enable_connect_protocol = parse_flag(val)?,
                _ => {}
            }
        }
        Ok(out)
    }
}

/// Checks whether `frame_type` belongs to the HTTP/2 frame IDs disallowed on HTTP/3 streams.
#[must_use]
pub const fn is_forbidden_h2_frame_type(frame_type: u64) -> bool {
    matches!(frame_type, 0x02 | 0x06 | 0x08 | 0x09)
}

/// Decoded HTTP/3 datagram carrying a client bidirectional stream ID and payload slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct H3Datagram<'a> {
    /// Client-opened bidirectional QUIC stream identifier (multiple of 4).
    pub stream_id: u64,
    /// Application payload bytes following the quarter-stream-id varint.
    pub payload: &'a [u8],
}

impl<'a> H3Datagram<'a> {
    /// Packs `stream_id` (must be divisible by 4) and `payload` into an HTTP/3 datagram frame.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if `stream_id` is not a client bidirectional stream or overflows varint.
    pub fn pack(stream_id: u64, payload: &[u8]) -> Result<Vec<u8>, DomainError> {
        if !stream_id.is_multiple_of(4) {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "ORION_H3_DATAGRAM_STREAM",
                "HTTP/3 datagram requires a client-opened bidirectional stream identifier",
            ));
        }
        let quarter = stream_id >> 2;
        let mut wire = Vec::with_capacity(8 + payload.len());
        encode_quic_varint(quarter, &mut wire)?;
        wire.extend_from_slice(payload);
        Ok(wire)
    }

    /// Unpacks an HTTP/3 datagram frame into its stream identifier and payload slice.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if the quarter-stream-id varint is truncated or overflows 62 bits.
    pub fn unpack(wire: &'a [u8]) -> Result<Self, DomainError> {
        let (quarter, used) = decode_quic_varint(wire)?;
        if quarter >= (1_u64 << 60) {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "ORION_H3_DATAGRAM_OVERFLOW",
                "HTTP/3 datagram quarter-stream identifier overflows 62-bit QUIC varint",
            ));
        }
        Ok(Self {
            stream_id: quarter << 2,
            payload: &wire[used..],
        })
    }
}

fn parse_flag(val: u64) -> Result<bool, DomainError> {
    match val {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(DomainError::new(
            ErrorKind::InvalidInput,
            "ORION_H3_SETTINGS_INVALID_BOOL",
            "boolean HTTP/3 setting must be 0 or 1",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_round_trip_and_rejections() {
        let cfg = H3Settings {
            max_field_section_size: Some(16_384),
            qpack_max_table_capacity: 4096,
            qpack_blocked_streams: 16,
            h3_datagram: true,
            enable_connect_protocol: true,
        };
        let frame = cfg.encode_frame().expect("encode");
        let (ftype, u1) = decode_quic_varint(&frame).expect("ftype");
        assert_eq!(ftype, H3_SETTINGS_FRAME_ID);
        let (flen, u2) = decode_quic_varint(&frame[u1..]).expect("flen");
        let payload = &frame[u1 + u2..];
        assert_eq!(u64::try_from(payload.len()).unwrap_or(0), flen);
        assert_eq!(H3Settings::decode_payload(payload).expect("decode"), cfg);

        assert_eq!(
            H3Settings::decode_payload(&[0x03, 0x01])
                .expect_err("h2 reserved")
                .code(),
            "ORION_H3_SETTINGS_H2_RESERVED"
        );
        assert_eq!(
            H3Settings::decode_payload(&[0x06, 0x10, 0x06, 0x20])
                .expect_err("duplicate")
                .code(),
            "ORION_H3_SETTINGS_DUPLICATE"
        );
        assert_eq!(
            H3Settings::decode_payload(&[0x33, 0x02])
                .expect_err("invalid bool")
                .code(),
            "ORION_H3_SETTINGS_INVALID_BOOL"
        );
        assert_eq!(
            H3Settings::decode_payload(&[0x21, 0x07]).expect("grease"),
            H3Settings::default()
        );
        assert!(is_forbidden_h2_frame_type(0x02));
        assert!(is_forbidden_h2_frame_type(0x06));
        assert!(!is_forbidden_h2_frame_type(0x04));
    }

    #[test]
    fn datagram_round_trip_and_validation() {
        let wire = H3Datagram::pack(12, b"ping").expect("pack");
        let dgram = H3Datagram::unpack(&wire).expect("unpack");
        assert_eq!(dgram.stream_id, 12);
        assert_eq!(dgram.payload, b"ping");
        assert_eq!(
            H3Datagram::pack(2, b"x").expect_err("non-client-bidi").code(),
            "ORION_H3_DATAGRAM_STREAM"
        );
    }
}
