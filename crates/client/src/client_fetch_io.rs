//! Blocking UDS stream exchange and leaf-certificate SPKI pin verification.

#[cfg(unix)]
use std::io::{Read, Write};
use std::path::Path;
use std::time::Duration;

use orion_contracts::{DomainError, ErrorKind};

use crate::client::OutboundHttpClient;
use crate::outbound::PinConfig;

/// Reads one bounded HTTP response from a Unix domain socket.
#[cfg(unix)]
pub(crate) fn unix_roundtrip(
    path: &Path,
    wire: &[u8],
    timeout: Duration,
    total_cap: usize,
) -> Result<Vec<u8>, DomainError> {
    if timeout.is_zero() {
        return Err(OutboundHttpClient::error(
            ErrorKind::InvalidInput,
            "FACADE_INVALID_TIMEOUT",
            "outbound timeout must be positive",
        ));
    }
    let mut stream = std::os::unix::net::UnixStream::connect(path).map_err(|_e| {
        OutboundHttpClient::error(ErrorKind::Unavailable, "FACADE_CONNECT_FAILED", "outbound unix connect failed")
    })?;
    stream.set_read_timeout(Some(timeout)).map_err(|_e| {
        OutboundHttpClient::error(ErrorKind::InvalidInput, "FACADE_INVALID_TIMEOUT", "invalid unix read timeout")
    })?;
    stream.set_write_timeout(Some(timeout)).map_err(|_e| {
        OutboundHttpClient::error(ErrorKind::InvalidInput, "FACADE_INVALID_TIMEOUT", "invalid unix write timeout")
    })?;
    stream.write_all(wire).map_err(|_e| {
        OutboundHttpClient::error(ErrorKind::Unavailable, "FACADE_WRITE_FAILED", "outbound unix write failed")
    })?;
    let probe_cap = total_cap.saturating_add(1);
    let mut received = Vec::new();
    let mut chunk = [0_u8; 8_192];
    while received.len() < probe_cap {
        let cap = (probe_cap - received.len()).min(chunk.len());
        let read = stream.read(&mut chunk[..cap]).map_err(|_e| {
            OutboundHttpClient::error(ErrorKind::Unavailable, "FACADE_READ_FAILED", "outbound unix read failed")
        })?;
        if read == 0 {
            break;
        }
        received.extend_from_slice(&chunk[..read]);
    }
    Ok(received)
}

#[cfg(not(unix))]
pub(crate) fn unix_roundtrip(
    _path: &Path,
    _wire: &[u8],
    _timeout: Duration,
    _total_cap: usize,
) -> Result<Vec<u8>, DomainError> {
    Err(OutboundHttpClient::error(
        ErrorKind::InvalidInput,
        "FACADE_UNSUPPORTED_FETCH",
        "unix sockets are unsupported on this target",
    ))
}

#[cfg(any(all(feature = "rest", feature = "tls"), test))]
struct DerTlv<'a> {
    tag: u8,
    full: &'a [u8],
    val: &'a [u8],
    rest: &'a [u8],
}

#[cfg(any(all(feature = "rest", feature = "tls"), test))]
fn read_der_tlv(input: &[u8]) -> Option<DerTlv<'_>> {
    let &tag = input.first()?;
    if (tag & 0x1f) == 0x1f {
        return None;
    }
    let &len_byte = input.get(1)?;
    let (hdr_len, val_len) = if len_byte < 0x80 {
        (2_usize, usize::from(len_byte))
    } else {
        if len_byte == 0x80 {
            return None;
        }
        let octets = usize::from(len_byte & 0x7f);
        if octets > core::mem::size_of::<usize>() {
            return None;
        }
        let len_slice = input.get(2..2 + octets)?;
        if len_slice.first() == Some(&0) {
            return None;
        }
        let mut val_len = 0_usize;
        for &b in len_slice {
            val_len = val_len.checked_mul(256)?.checked_add(usize::from(b))?;
        }
        if val_len < 0x80 {
            return None;
        }
        (2 + octets, val_len)
    };
    let end = hdr_len.checked_add(val_len)?;
    let full = input.get(..end)?;
    let val = input.get(hdr_len..end)?;
    let rest = input.get(end..)?;
    Some(DerTlv { tag, full, val, rest })
}

/// Rejects chunked/encoded transfers and verifies single `Content-Length` parity against `body`.
/// Responses to `HEAD` and statuses without a body (`204`, `304`) are
/// exempt from the parity check: they may declare a length while
/// carrying no body bytes.
pub(crate) fn validate_body_framing(head: &str, body: &[u8], verb: &str, status: u16) -> Result<(), DomainError> {
    let exempt = verb.eq_ignore_ascii_case("HEAD") || status == 204 || status == 304;
    if OutboundHttpClient::header_value(head, "transfer-encoding").is_some() {
        return Err(OutboundHttpClient::error(
            ErrorKind::InvalidInput,
            "FACADE_UNSUPPORTED_TRANSFER_ENCODING",
            "encoded or chunked transfer is unsupported",
        ));
    }
    let mut content_lengths = head
        .lines()
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .filter(|(k, _)| k.trim().eq_ignore_ascii_case("content-length"))
        .map(|(_, v)| v.trim());
    if let Some(first_len) = content_lengths.next() {
        if content_lengths.next().is_some() {
            return Err(OutboundHttpClient::error(
                ErrorKind::InvalidInput,
                "FACADE_MALFORMED_RESPONSE",
                "duplicate content-length headers",
            ));
        }
        let declared = first_len.parse::<usize>().map_err(|_e| {
            OutboundHttpClient::error(ErrorKind::InvalidInput, "FACADE_MALFORMED_RESPONSE", "invalid content-length")
        })?;
        if exempt {
            return Ok(());
        }
        if body.len() < declared {
            return Err(OutboundHttpClient::error(
                ErrorKind::Unavailable,
                "FACADE_TRUNCATED_RESPONSE",
                "outbound response body truncated before content-length",
            ));
        }
        if body.len() > declared {
            return Err(OutboundHttpClient::error(
                ErrorKind::InvalidInput,
                "FACADE_MALFORMED_RESPONSE",
                "outbound response exceeded declared content-length",
            ));
        }
    }
    Ok(())
}

/// Extracts the DER-encoded `SubjectPublicKeyInfo` TLV from an X.509 leaf certificate.
#[cfg(any(all(feature = "rest", feature = "tls"), test))]
pub(crate) fn extract_x509_spki_der(cert_der: &[u8]) -> Option<&[u8]> {
    let cert = read_der_tlv(cert_der)?;
    if cert.tag != 0x30 {
        return None;
    }
    let tbs = read_der_tlv(cert.val)?;
    if tbs.tag != 0x30 {
        return None;
    }
    let mut cursor = tbs.val;
    if let Some(version) = read_der_tlv(cursor)
        && version.tag == 0xa0
    {
        cursor = version.rest;
    }
    // Skip serialNumber, signature, issuer, validity, subject (5 TLVs).
    for _ in 0..5 {
        cursor = read_der_tlv(cursor)?.rest;
    }
    let spki = read_der_tlv(cursor)?;
    (spki.tag == 0x30).then_some(spki.full)
}

/// Verifies either full leaf DER fingerprint or extracted X.509 SPKI DER fingerprint
/// against `pins` (accepting both hex and Base64 `sha256/...` pins).
#[cfg(any(all(feature = "rest", feature = "tls"), test))]
pub(crate) fn verify_peer_cert_pins(leaf_der: &[u8], pins: &PinConfig) -> Result<(), DomainError> {
    let cert_fp = orion_crypto::spki_fingerprint(leaf_der);
    let spki_fp = extract_x509_spki_der(leaf_der).map(orion_crypto::spki_fingerprint);
    let matched = pins.allowed_pins.iter().any(|pin| {
        orion_crypto::verify_spki_pin(&cert_fp, pin).is_ok()
            || spki_fp
                .as_deref()
                .is_some_and(|fp| orion_crypto::verify_spki_pin(fp, pin).is_ok())
    });
    if matched {
        Ok(())
    } else {
        Err(DomainError::new(
            ErrorKind::Forbidden,
            "FACADE_SPKI_PIN_MISMATCH",
            "outbound SPKI pin verification failed",
        ))
    }
}

#[cfg(all(feature = "rest", feature = "tls"))]
/// Pinned HTTPS round-trip exchange over a verified TLS connection.
///
/// # Errors
///
/// Returns [`DomainError`] on connection, TLS, timeout or size-cap failure.
pub fn https_roundtrip_pinned(
    addr: std::net::SocketAddr,
    sni: &str,
    ca_pem: Option<&[u8]>,
    pins: Option<&PinConfig>,
    timeout: Duration,
    wire: &[u8],
    cap: usize,
) -> Result<Vec<u8>, DomainError> {
    let ca = ca_pem.unwrap_or_default();
    orion_transport_rest::https_exchange_blocking_with_peer_check(
        addr,
        sni,
        ca,
        timeout,
        wire,
        cap,
        |leaf_der| {
            if let Some(pin_cfg) = pins {
                verify_peer_cert_pins(leaf_der, pin_cfg)
                    .map_err(orion_transport_rest::RestError::Domain)?;
            }
            Ok(())
        },
    )
    .map_err(|err| match err {
        orion_transport_rest::RestError::Domain(domain) => domain,
        orion_transport_rest::RestError::PayloadLimitExceeded => OutboundHttpClient::error(
            ErrorKind::InvalidInput,
            "FACADE_RESPONSE_TOO_LARGE",
            "outbound response exceeded size cap",
        ),
        _ => OutboundHttpClient::error(
            ErrorKind::Unavailable,
            "FACADE_TLS_FAILED",
            "outbound tls exchange failed",
        ),
    })
}

/// HTTPS exchange presenting a client certificate pair when both
/// halves are present; without a pair this is the plain pinned
/// exchange. The caller validates that exactly one half is an error.
///
/// # Errors
///
/// Returns [`DomainError`] on connection, TLS, timeout or size-cap failure.
#[cfg(all(feature = "rest", feature = "tls"))]
#[expect(clippy::too_many_arguments, reason = "pinned exchange signature mirrors https_roundtrip_pinned plus the client pair")]
pub fn https_roundtrip_pinned_mtls(
    addr: std::net::SocketAddr,
    sni: &str,
    ca_pem: Option<&[u8]>,
    pins: Option<&PinConfig>,
    client_pair: Option<(&[u8], &[u8])>,
    timeout: Duration,
    wire: &[u8],
    cap: usize,
) -> Result<Vec<u8>, DomainError> {
    let ca = ca_pem.unwrap_or_default();
    let exchange = match client_pair {
        Some((cert_pem, key_pem)) if pins.is_some() => {
            let pin_cfg = pins;
            orion_transport_rest::https_exchange_blocking_with_client_cert_and_peer_check(
                addr,
                sni,
                ca,
                cert_pem,
                key_pem,
                timeout,
                wire,
                cap,
                |leaf_der| {
                    if let Some(pin_cfg) = pin_cfg {
                        verify_peer_cert_pins(leaf_der, pin_cfg).map_err(orion_transport_rest::RestError::Domain)?;
                    }
                    Ok(())
                },
            )
        }
        Some((cert_pem, key_pem)) => orion_transport_rest::https_exchange_blocking_with_client_cert(
            addr, sni, ca, cert_pem, key_pem, timeout, wire, cap,
        ),
        None => {
            return https_roundtrip_pinned(addr, sni, ca_pem, pins, timeout, wire, cap);
        }
    };
    exchange.map_err(|err| match err {
        orion_transport_rest::RestError::Domain(domain) => domain,
        orion_transport_rest::RestError::PayloadLimitExceeded => OutboundHttpClient::error(
            ErrorKind::InvalidInput,
            "FACADE_RESPONSE_TOO_LARGE",
            "outbound response exceeded size cap",
        ),
        _ => OutboundHttpClient::error(ErrorKind::Unavailable, "FACADE_TLS_FAILED", "outbound tls exchange failed"),
    })
}

#[cfg(not(all(feature = "rest", feature = "tls")))]
/// Pinned HTTPS round-trip with an optional client certificate pair.
pub fn https_roundtrip_pinned_mtls(
    _addr: std::net::SocketAddr,
    _sni: &str,
    _ca_pem: Option<&[u8]>,
    _pins: Option<&PinConfig>,
    _client_pair: Option<(&[u8], &[u8])>,
    _timeout: Duration,
    _wire: &[u8],
    _cap: usize,
) -> Result<Vec<u8>, DomainError> {
    Err(OutboundHttpClient::error(
        ErrorKind::Forbidden,
        "FACADE_TLS_DELEGATED",
        "tls transport requires a configured ca bundle or a trusted proxy",
    ))
}

#[cfg(not(all(feature = "rest", feature = "tls")))]
/// Pinned HTTPS round-trip exchange over a verified TLS connection.
///
/// # Errors
///
/// Returns [`DomainError`] on connection, TLS, timeout or size-cap failure.
pub fn https_roundtrip_pinned(
    _addr: std::net::SocketAddr,
    _sni: &str,
    _ca_pem: Option<&[u8]>,
    _pins: Option<&PinConfig>,
    _timeout: Duration,
    _wire: &[u8],
    _cap: usize,
) -> Result<Vec<u8>, DomainError> {
    Err(OutboundHttpClient::error(
        ErrorKind::Forbidden,
        "FACADE_TLS_DELEGATED",
        "tls transport requires a configured ca bundle or a trusted proxy",
    ))
}

#[cfg(test)]
mod tests {
    use super::{extract_x509_spki_der, read_der_tlv};

    #[test]
    fn der_parser_rejects_high_tag_indefinite_and_non_canonical_lengths() {
        assert!(read_der_tlv(&[0x3f, 0x01, 0x00]).is_none(), "high-tag form rejected");
        assert!(read_der_tlv(&[0x30, 0x80, 0x00, 0x00]).is_none(), "indefinite length rejected");
        assert!(read_der_tlv(&[0x30, 0x81, 0x05, 1, 2, 3, 4, 5]).is_none(), "non-canonical short in long form");
        assert!(read_der_tlv(&[0x30, 0x82, 0x00, 0x80]).is_none(), "leading zero length octet rejected");
        assert!(extract_x509_spki_der(&[0x30, 0x02, 0x05, 0x00]).is_none());
    }
}
