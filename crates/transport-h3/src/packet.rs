//! Zero-unsafe RFC 9000 §17 QUIC long/short packet header decoder.

use orion_contracts::{DomainError, ErrorKind};

use crate::decode_quic_varint;

/// QUIC v1 version constant (`0x0000_0001`).
pub const QUIC_VERSION_1: u32 = 0x0000_0001;
/// Minimum UDP datagram length for a QUIC `Initial` packet (RFC 9000 §14.1).
pub const MIN_INITIAL_DATAGRAM_BYTES: usize = 1_200;

/// RFC 9000 §17 QUIC packet header type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PacketKind {
    /// Long-header `Initial` packet (`0x00`).
    Initial,
    /// Long-header `0-RTT` packet (`0x01`).
    ZeroRtt,
    /// Long-header `Handshake` packet (`0x02`).
    Handshake,
    /// Long-header `Retry` packet (`0x03`).
    Retry,
    /// Long-header `Version Negotiation` packet (`version == 0`).
    VersionNegotiation,
    /// Short-header `1-RTT` packet (header form bit `0`).
    Short,
}

/// Parsed QUIC packet header view referencing the caller's datagram buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketHeader<'a> {
    /// Packet header variant.
    pub kind: PacketKind,
    /// QUIC version for long-header packets (`None` for `Short`).
    pub version: Option<u32>,
    /// Value of the QUIC Fixed Bit (`0x40`); may be greased per RFC 9287.
    pub fixed_bit: bool,
    /// Destination Connection ID slice (empty for `Short` since length is context-defined).
    pub dcid: &'a [u8],
    /// Source Connection ID slice (empty for `Short`).
    pub scid: &'a [u8],
    /// Token slice for `Initial` packets (empty for all other variants).
    pub token: &'a [u8],
}

/// Parses a QUIC packet header from a raw UDP datagram slice.
///
/// # Errors
///
/// Returns [`DomainError`] if the datagram is empty, truncated, or violates
/// RFC 9000 §17.2 connection-ID length limits for QUIC v1 (`<= 20` bytes).
pub fn parse_packet_header(datagram: &[u8]) -> Result<PacketHeader<'_>, DomainError> {
    let Some(&first) = datagram.first() else {
        return Err(packet_err("empty QUIC datagram"));
    };
    let fixed_bit = (first & 0x40) != 0;
    if (first & 0x80) == 0 {
        return Ok(PacketHeader {
            kind: PacketKind::Short,
            version: None,
            fixed_bit,
            dcid: &[],
            scid: &[],
            token: &[],
        });
    }
    if datagram.len() < 7 {
        return Err(packet_err("truncated QUIC long header"));
    }
    let version = u32::from_be_bytes([datagram[1], datagram[2], datagram[3], datagram[4]]);
    let dcid_len = usize::from(datagram[5]);
    if version == QUIC_VERSION_1 && dcid_len > 20 {
        return Err(packet_err("QUIC v1 DCID exceeds 20 bytes"));
    }
    let dcid_end = 6_usize.saturating_add(dcid_len);
    if dcid_end >= datagram.len() {
        return Err(packet_err("truncated QUIC DCID"));
    }
    let dcid = &datagram[6..dcid_end];

    let scid_len = usize::from(datagram[dcid_end]);
    if version == QUIC_VERSION_1 && scid_len > 20 {
        return Err(packet_err("QUIC v1 SCID exceeds 20 bytes"));
    }
    let scid_start = dcid_end + 1;
    let scid_end = scid_start.saturating_add(scid_len);
    if scid_end > datagram.len() {
        return Err(packet_err("truncated QUIC SCID"));
    }
    let scid = &datagram[scid_start..scid_end];

    if version == 0 {
        return Ok(PacketHeader {
            kind: PacketKind::VersionNegotiation,
            version: Some(0),
            fixed_bit,
            dcid,
            scid,
            token: &[],
        });
    }

    let kind = match (first & 0x30) >> 4 {
        0 => PacketKind::Initial,
        1 => PacketKind::ZeroRtt,
        2 => PacketKind::Handshake,
        _ => PacketKind::Retry,
    };

    let token = if kind == PacketKind::Initial {
        let (tok_len_u64, used) = decode_quic_varint(&datagram[scid_end..])?;
        let tok_len = usize::try_from(tok_len_u64)
            .map_err(|_e| packet_err("QUIC Initial token length overflow"))?;
        let tok_start = scid_end + used;
        let tok_end = tok_start
            .checked_add(tok_len)
            .ok_or_else(|| packet_err("QUIC Initial token overflow"))?;
        datagram
            .get(tok_start..tok_end)
            .ok_or_else(|| packet_err("truncated QUIC Initial token"))?
    } else {
        &[]
    };

    Ok(PacketHeader {
        kind,
        version: Some(version),
        fixed_bit,
        dcid,
        scid,
        token,
    })
}

/// Validates a client QUIC v1 `Initial` datagram per RFC 9000 §14.1 and §7.2:
/// minimum 1200-byte UDP payload, `PacketKind::Initial`, `QUIC_VERSION_1`, and
/// `dcid.len() >= 8`.
///
/// # Errors
///
/// Returns [`DomainError`] if any Initial anti-amplification or version check fails.
pub fn validate_initial_packet(datagram: &[u8]) -> Result<PacketHeader<'_>, DomainError> {
    if datagram.len() < MIN_INITIAL_DATAGRAM_BYTES {
        return Err(DomainError::new(
            ErrorKind::InvalidInput,
            "ORION_H3_INITIAL_TOO_SHORT",
            "QUIC Initial datagram is shorter than 1200 bytes",
        ));
    }
    let header = parse_packet_header(datagram)?;
    if header.kind != PacketKind::Initial || header.version != Some(QUIC_VERSION_1) {
        return Err(packet_err("expected QUIC v1 Initial packet"));
    }
    if header.dcid.len() < 8 {
        return Err(DomainError::new(
            ErrorKind::InvalidInput,
            "ORION_H3_INITIAL_DCID_SHORT",
            "QUIC Initial DCID must be at least 8 bytes",
        ));
    }
    Ok(header)
}

fn packet_err(msg: &'static str) -> DomainError {
    DomainError::new(ErrorKind::InvalidInput, "ORION_H3_PACKET_INVALID", msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_initial_short_and_version_negotiation() {
        let mut initial = vec![0xc0, 0x00, 0x00, 0x00, 0x01, 8];
        initial.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        initial.push(4);
        initial.extend_from_slice(&[9, 10, 11, 12]);
        initial.push(2);
        initial.extend_from_slice(&[0xaa, 0xbb]);
        initial.resize(MIN_INITIAL_DATAGRAM_BYTES, 0);

        let hdr = validate_initial_packet(&initial).expect("valid initial");
        assert_eq!(hdr.kind, PacketKind::Initial);
        assert_eq!(hdr.version, Some(QUIC_VERSION_1));
        assert!(hdr.fixed_bit);
        assert_eq!(hdr.dcid, &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(hdr.scid, &[9, 10, 11, 12]);
        assert_eq!(hdr.token, &[0xaa, 0xbb]);

        assert_eq!(
            validate_initial_packet(&initial[..100])
                .expect_err("short initial")
                .code(),
            "ORION_H3_INITIAL_TOO_SHORT"
        );

        let short = parse_packet_header(&[0x40, 0x01, 0x02]).expect("short");
        assert_eq!(short.kind, PacketKind::Short);
        assert!(short.fixed_bit);

        let vn = parse_packet_header(&[0x80, 0, 0, 0, 0, 2, 1, 2, 2, 3, 4]).expect("vn");
        assert_eq!(vn.kind, PacketKind::VersionNegotiation);
        assert_eq!(vn.version, Some(0));
    }
}
