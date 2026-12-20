//! Blocking HTTPS exchange and JWS signature primitives over the TLS provider
//! already linked for serving; no rustls type crosses the public surface.

use std::io::{ErrorKind as IoErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use rustls::SignatureScheme;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};

use crate::error::RestError;

/// JWS algorithms verifiable and signable through the linked crypto provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum JwsAsymmetricAlg {
    /// RSASSA-PKCS1-v1_5 with SHA-256 (`RS256`).
    Rs256,
    /// ECDSA over P-256 with SHA-256 (`ES256`, raw `r || s` signatures).
    Es256,
    /// `EdDSA` over Ed25519.
    EdDsa,
}

impl JwsAsymmetricAlg {
    const fn scheme(self) -> SignatureScheme {
        match self {
            Self::Rs256 => SignatureScheme::RSA_PKCS1_SHA256,
            Self::Es256 => SignatureScheme::ECDSA_NISTP256_SHA256,
            Self::EdDsa => SignatureScheme::ED25519,
        }
    }
}

/// Signature creation or verification failure (details are never exposed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JwsSignatureError;

impl core::fmt::Display for JwsSignatureError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("jws signature rejected")
    }
}

impl std::error::Error for JwsSignatureError {}

/// Verifies a JWS signature over `message`.
///
/// `public_key` is the PKCS#1 `RSAPublicKey` DER for `RS256`, the SEC1
/// uncompressed point (`0x04 || x || y`) for `ES256`, and the raw 32-byte
/// key for `EdDSA`. `ES256` signatures are the 64-byte `r || s` JWS form.
///
/// # Errors
///
/// Returns [`JwsSignatureError`] for malformed keys or signatures and on mismatch.
pub fn verify_jws_signature(
    alg: JwsAsymmetricAlg,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), JwsSignatureError> {
    let converted;
    let signature = if alg == JwsAsymmetricAlg::Es256 {
        converted = raw_to_der(signature).ok_or(JwsSignatureError)?;
        converted.as_slice()
    } else {
        signature
    };
    let algorithms = rustls::crypto::ring::default_provider().signature_verification_algorithms;
    for (scheme, candidates) in algorithms.mapping {
        if *scheme != alg.scheme() {
            continue;
        }
        for candidate in *candidates {
            if candidate.verify_signature(public_key, message, signature).is_ok() {
                return Ok(());
            }
        }
    }
    Err(JwsSignatureError)
}

/// Signs `message` with a PKCS#8 private key (for token issuers and tests).
///
/// `ES256` output is the 64-byte `r || s` JWS form.
///
/// # Errors
///
/// Returns [`JwsSignatureError`] for unsupported keys or signing failure.
pub fn sign_jws_pkcs8(
    alg: JwsAsymmetricAlg,
    pkcs8_der: &[u8],
    message: &[u8],
) -> Result<Vec<u8>, JwsSignatureError> {
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8_der.to_vec()));
    let signing = rustls::crypto::ring::sign::any_supported_type(&key).map_err(|_e| JwsSignatureError)?;
    let signer = signing.choose_scheme(&[alg.scheme()]).ok_or(JwsSignatureError)?;
    let signature = signer.sign(message).map_err(|_e| JwsSignatureError)?;
    if alg == JwsAsymmetricAlg::Es256 {
        return der_to_raw(&signature).ok_or(JwsSignatureError);
    }
    Ok(signature)
}

fn der_integer(value: &[u8], out: &mut Vec<u8>) -> Option<()> {
    let start = value.iter().position(|byte| *byte != 0)?;
    let trimmed = &value[start..];
    let pad = usize::from(trimmed[0] & 0x80 != 0);
    out.push(0x02);
    out.push(u8::try_from(trimmed.len() + pad).ok()?);
    if pad == 1 {
        out.push(0);
    }
    out.extend_from_slice(trimmed);
    Some(())
}

fn raw_to_der(raw: &[u8]) -> Option<Vec<u8>> {
    if raw.len() != 64 {
        return None;
    }
    let mut body = Vec::with_capacity(70);
    der_integer(&raw[..32], &mut body)?;
    der_integer(&raw[32..], &mut body)?;
    let mut out = Vec::with_capacity(body.len() + 2);
    out.push(0x30);
    out.push(u8::try_from(body.len()).ok()?);
    out.extend_from_slice(&body);
    Some(out)
}

fn read_der_integer(input: &[u8]) -> Option<(&[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&len, rest) = rest.split_first()?;
    let len = usize::from(len);
    if tag != 0x02 || len == 0 || len > rest.len() {
        return None;
    }
    Some((&rest[..len], &rest[len..]))
}

fn der_to_raw(der: &[u8]) -> Option<Vec<u8>> {
    let (&tag, rest) = der.split_first()?;
    let (&len, body) = rest.split_first()?;
    if tag != 0x30 || usize::from(len) != body.len() {
        return None;
    }
    let (r, rest) = read_der_integer(body)?;
    let (s, rest) = read_der_integer(rest)?;
    if !rest.is_empty() {
        return None;
    }
    let mut out = vec![0_u8; 64];
    let (left, right) = out.split_at_mut(32);
    for (slot, value) in [(left, r), (right, s)] {
        let value = value.strip_prefix(&[0]).unwrap_or(value);
        if value.len() > 32 {
            return None;
        }
        slot[32 - value.len()..].copy_from_slice(value);
    }
    Some(out)
}

/// Performs one blocking HTTPS request/response exchange.
///
/// The server certificate is verified against `ca_pem` for `server_name`
/// (TLS 1.2/1.3, system roots are never consulted). The caller owns SSRF
/// validation and address pinning: only `addr` is dialled. The response is
/// read until close and bounded by `max_bytes`.
///
/// # Errors
///
/// Returns [`RestError::TlsConfigError`] when the CA bundle, server name,
/// connection, handshake, or I/O fails.
pub fn https_exchange_blocking(
    addr: SocketAddr,
    server_name: &str,
    ca_pem: &[u8],
    timeout: Duration,
    request: &[u8],
    max_bytes: usize,
) -> Result<Vec<u8>, RestError> {
    https_exchange_blocking_with_peer_check(
        addr,
        server_name,
        ca_pem,
        timeout,
        request,
        max_bytes,
        |_leaf| Ok(()),
    )
}

/// Performs one blocking HTTPS exchange, validating the presented leaf certificate
/// DER bytes with `check_leaf_der` after handshake and before writing `request`.
///
/// # Errors
///
/// Returns [`RestError::TlsConfigError`] on TLS setup/IO failures, or any error
/// returned by `check_leaf_der`.
pub fn https_exchange_blocking_with_peer_check<F>(
    addr: SocketAddr,
    server_name: &str,
    ca_pem: &[u8],
    timeout: Duration,
    request: &[u8],
    max_bytes: usize,
    check_leaf_der: F,
) -> Result<Vec<u8>, RestError>
where
    F: FnOnce(&[u8]) -> Result<(), RestError>,
{
    https_exchange_inner(addr, server_name, ca_pem, None, timeout, request, max_bytes, check_leaf_der)
}

/// Performs one blocking HTTPS exchange presenting a client
/// certificate (mutual TLS) from PEM bytes: `CERTIFICATE` for the
/// certificate chain and a PKCS#8 `PRIVATE KEY` for the key.
///
/// # Errors
///
/// Returns [`RestError::TlsConfigError`] on TLS setup/IO failures,
/// including unparsable client certificate or key material.
#[expect(clippy::too_many_arguments, reason = "exchange parameters mirror the peer-check variant plus the client pair")]
pub fn https_exchange_blocking_with_client_cert(
    addr: SocketAddr,
    server_name: &str,
    ca_pem: &[u8],
    client_cert_pem: &[u8],
    client_key_pem: &[u8],
    timeout: Duration,
    request: &[u8],
    max_bytes: usize,
) -> Result<Vec<u8>, RestError> {
    https_exchange_inner(
        addr,
        server_name,
        ca_pem,
        Some((client_cert_pem, client_key_pem)),
        timeout,
        request,
        max_bytes,
        |_leaf| Ok(()),
    )
}

/// Performs one blocking HTTPS exchange presenting a client
/// certificate pair and validating the peer leaf with
/// `check_leaf_der` after the handshake.
///
/// # Errors
///
/// Returns [`RestError::TlsConfigError`] on TLS setup/IO failures,
/// or any error returned by `check_leaf_der`.
#[expect(clippy::too_many_arguments, reason = "exchange parameters mirror the peer-check variant plus the client pair")]
pub fn https_exchange_blocking_with_client_cert_and_peer_check<F>(
    addr: SocketAddr,
    server_name: &str,
    ca_pem: &[u8],
    client_cert_pem: &[u8],
    client_key_pem: &[u8],
    timeout: Duration,
    request: &[u8],
    max_bytes: usize,
    check_leaf_der: F,
) -> Result<Vec<u8>, RestError>
where
    F: FnOnce(&[u8]) -> Result<(), RestError>,
{
    https_exchange_inner(
        addr,
        server_name,
        ca_pem,
        Some((client_cert_pem, client_key_pem)),
        timeout,
        request,
        max_bytes,
        check_leaf_der,
    )
}

#[expect(clippy::too_many_arguments, reason = "internal exchange carries the peer-check variant plus the optional client pair")]
fn https_exchange_inner<F>(
    addr: SocketAddr,
    server_name: &str,
    ca_pem: &[u8],
    client_pair: Option<(&[u8], &[u8])>,
    timeout: Duration,
    request: &[u8],
    max_bytes: usize,
    check_leaf_der: F,
) -> Result<Vec<u8>, RestError>
where
    F: FnOnce(&[u8]) -> Result<(), RestError>,
{
    let mut roots = rustls::RootCertStore::empty();
    for ca in CertificateDer::pem_slice_iter(ca_pem) {
        roots.add(ca.map_err(|_e| RestError::TlsConfigError)?).map_err(|_e| RestError::TlsConfigError)?;
    }
    if roots.is_empty() {
        return Err(RestError::TlsConfigError);
    }
    let builder = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|_e| RestError::TlsConfigError)?
        .with_root_certificates(roots);
    let mut config = match client_pair {
        Some((cert_pem, key_pem)) => {
            let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_e| RestError::TlsConfigError)?;
            if certs.is_empty() {
                return Err(RestError::TlsConfigError);
            }
            let key = PrivateKeyDer::from_pem_slice(key_pem).map_err(|_e| RestError::TlsConfigError)?;
            builder.with_client_auth_cert(certs, key).map_err(|_e| RestError::TlsConfigError)
        }
        None => Ok(builder.with_no_client_auth()),
    }?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let name = ServerName::try_from(server_name.to_owned()).map_err(|_e| RestError::TlsConfigError)?;
    let mut connection = rustls::ClientConnection::new(Arc::new(config), name).map_err(|_e| RestError::TlsConfigError)?;
    let mut tcp = TcpStream::connect_timeout(&addr, timeout).map_err(|_e| RestError::TlsConfigError)?;
    tcp.set_nonblocking(false).map_err(|_e| RestError::TlsConfigError)?;
    tcp.set_read_timeout(Some(timeout)).map_err(|_e| RestError::TlsConfigError)?;
    tcp.set_write_timeout(Some(timeout)).map_err(|_e| RestError::TlsConfigError)?;
    while connection.is_handshaking() {
        connection.complete_io(&mut tcp).map_err(|_e| RestError::TlsConfigError)?;
    }
    let leaf = connection
        .peer_certificates()
        .and_then(|certs| certs.first())
        .ok_or(RestError::TlsConfigError)?;
    check_leaf_der(leaf.as_ref())?;
    let mut stream = rustls::StreamOwned::new(connection, tcp);
    stream.write_all(request).map_err(|_e| RestError::TlsConfigError)?;
    stream.flush().map_err(|_e| RestError::TlsConfigError)?;
    let mut received = Vec::new();
    let mut chunk = [0_u8; 8_192];
    loop {
        let remaining = max_bytes.saturating_sub(received.len());
        if remaining == 0 {
            let mut extra = [0_u8; 1];
            match stream.read(&mut extra) {
                Ok(0) => break,
                Ok(_) => return Err(RestError::PayloadLimitExceeded),
                Err(err) if err.kind() == IoErrorKind::UnexpectedEof && !received.is_empty() => break,
                Err(_err) => return Err(RestError::TlsConfigError),
            }
        }
        let cap = remaining.min(chunk.len());
        match stream.read(&mut chunk[..cap]) {
            Ok(0) => break,
            Ok(read) => received.extend_from_slice(&chunk[..read]),
            Err(err) if err.kind() == IoErrorKind::UnexpectedEof && !received.is_empty() => break,
            Err(_err) => return Err(RestError::TlsConfigError),
        }
    }
    Ok(received)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn es256_signature_forms_roundtrip_and_reject_malformed() {
        let mut raw = [0_u8; 64];
        raw[31] = 0x81;
        raw[63] = 0x05;
        let der = raw_to_der(&raw).expect("der");
        assert_eq!(der_to_raw(&der).expect("raw"), raw.to_vec());
        assert!(raw_to_der(&[0_u8; 64]).is_none(), "zero scalars are rejected");
        assert!(raw_to_der(&raw[..63]).is_none(), "length is pinned to 64");
        assert!(der_to_raw(&der[..der.len() - 1]).is_none());
    }
}
