//! PKCS#12 bundle extraction for the TLS server configuration.

use super::{ServerTlsConfig, TlsMinVersion};
use crate::error::RestError;

/// Builds a [`ServerTlsConfig`] from PKCS#12 DER bytes.
///
/// Empty-password bundles are not supported: the `p12` crate
/// encodes `""` as a two zero bytes BMP string, which differs
/// from the zero-length password encoding some producers emit.
/// Bundles with more than one private key are rejected instead
/// of silently picking the first.
///
/// The bundle is parsed with the pure-Rust `p12` crate (legacy
/// SHA1-based PBE algorithms; modern PBES2/AES bundles are
/// rejected as `TlsConfigError`), the MAC is verified against
/// `password`, and the extracted certificates/key are re-encoded
/// as PEM for the existing rustls pipeline.
///
/// # Errors
///
/// Returns [`RestError::TlsConfigError`] on parse, MAC, or
/// missing cert/key failures.
#[cfg(feature = "tls")]
pub fn server_tls_config_from_pkcs12(
    der: &[u8],
    password: &str,
    min_tls_version: TlsMinVersion,
) -> Result<ServerTlsConfig, RestError> {
    let parsed = p12::PFX::parse(der).ok().ok_or(RestError::TlsConfigError)?;
    if !parsed.verify_mac(password) {
        return Err(RestError::TlsConfigError);
    }
    let certs = parsed.cert_bags(password).ok().ok_or(RestError::TlsConfigError)?;
    let keys = parsed.key_bags(password).ok().ok_or(RestError::TlsConfigError)?;
    let (Some(key), false) = (keys.first(), certs.is_empty()) else {
        return Err(RestError::TlsConfigError);
    };
    if keys.len() != 1 {
        return Err(RestError::TlsConfigError);
    }
    let mut cert_chain_pem = Vec::new();
    for cert in &certs {
        cert_chain_pem.extend_from_slice(pem_encode("CERTIFICATE", cert).as_bytes());
    }
    Ok(ServerTlsConfig {
        cert_chain_pem,
        private_key_pem: pem_encode("PRIVATE KEY", key).into_bytes(),
        client_ca_pem: None,
        min_tls_version,
        enable_early_data: false,
    })
}

#[cfg(feature = "tls")]
fn pem_encode(label: &str, der: &[u8]) -> String {
    use std::fmt::Write as _;
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut body = String::with_capacity(der.len() * 4 / 3 + 8);
    for chunk in der.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        body.push(char::from(ALPHABET[usize::try_from((n >> 18) & 63).unwrap_or(0)]));
        body.push(char::from(ALPHABET[usize::try_from((n >> 12) & 63).unwrap_or(0)]));
        body.push(if chunk.len() > 1 { char::from(ALPHABET[usize::try_from((n >> 6) & 63).unwrap_or(0)]) } else { '=' });
        body.push(if chunk.len() > 2 { char::from(ALPHABET[usize::try_from(n & 63).unwrap_or(0)]) } else { '=' });
    }
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in body.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap_or(""));
        out.push('\n');
    }
    let _ = writeln!(out, "-----END {label}-----");
    out
}

