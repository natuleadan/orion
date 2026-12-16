//! SPKI pin derivation and constant-time verification.
//!
//! The canonical form is `sha256/<lowercase hex>`; standard Base64 pins are
//! accepted on input for compatibility with existing configuration.

use alloc::string::String;

use crate::base64::decode_base64;
use crate::ct::ct_eq;
use crate::error::CryptoError;
use crate::sha2::sha256;

const PREFIX: &str = "sha256/";

fn hex_digit(value: u8) -> char {
    match value {
        0..=9 => char::from(b'0' + value),
        _ => char::from(b'a' + value - 10),
    }
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn decode_hex(text: &str) -> Option<[u8; 32]> {
    let bytes = text.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0_u8; 32];
    for (slot, pair) in out.iter_mut().zip(bytes.as_chunks::<2>().0) {
        *slot = (hex_value(pair[0])? << 4) | hex_value(pair[1])?;
    }
    Some(out)
}

fn strip_prefix(pin: &str) -> Option<&str> {
    pin.get(..PREFIX.len())
        .filter(|head| head.eq_ignore_ascii_case(PREFIX))
        .and_then(|_| pin.get(PREFIX.len()..))
}

/// Derives the canonical `sha256/<hex>` pin from DER certificate bytes.
///
/// # Examples
///
/// ```
/// use orion_crypto::spki_fingerprint;
///
/// let pin = spki_fingerprint(b"certificate-der");
/// assert!(pin.starts_with("sha256/"));
/// assert_eq!(pin.len(), 7 + 64);
/// ```
#[must_use]
pub fn spki_fingerprint(der: &[u8]) -> String {
    let digest = sha256(der);
    let mut out = String::from(PREFIX);
    for byte in digest {
        out.push(hex_digit(byte >> 4));
        out.push(hex_digit(byte & 0x0f));
    }
    out
}

/// Verifies a presented pin against a derived pin in constant time.
///
/// Hex is normalized to lowercase; Base64 input is decoded before comparison.
///
/// # Errors
///
/// Returns [`CryptoError::InvalidLength`] on malformed input and
/// [`CryptoError::PinMismatch`] when the digests differ.
///
/// # Examples
///
/// ```
/// use orion_crypto::{spki_fingerprint, verify_spki_pin};
///
/// let pin = spki_fingerprint(b"certificate-der");
/// if let Ok(()) = verify_spki_pin(&pin, &pin) {
///     assert!(verify_spki_pin(&pin, &spki_fingerprint(b"other")).is_err());
/// }
/// ```
pub fn verify_spki_pin(derived: &str, presented: &str) -> Result<(), CryptoError> {
    let derived_hex = strip_prefix(derived).ok_or(CryptoError::InvalidLength)?;
    let expected = decode_hex(&derived_hex.to_ascii_lowercase()).ok_or(CryptoError::InvalidLength)?;
    let presented_body = strip_prefix(presented).ok_or(CryptoError::InvalidLength)?;
    let actual = decode_hex(&presented_body.to_ascii_lowercase())
        .or_else(|| decode_base64(presented_body).ok().and_then(|v| v.try_into().ok()))
        .ok_or(CryptoError::InvalidLength)?;
    if ct_eq(&expected, &actual) {
        Ok(())
    } else {
        Err(CryptoError::PinMismatch)
    }
}

#[cfg(test)]
mod tests {
    use crate::{encode_base64, sha256};

    use super::*;

    #[test]
    fn canonical_pin_matches_hex_and_base64_forms() {
        let der = b"certificate-der";
        let pin = spki_fingerprint(der);
        assert_eq!(verify_spki_pin(&pin, &pin), Ok(()));
        let upper = pin.to_uppercase();
        assert_eq!(verify_spki_pin(&pin, &upper), Ok(()));
        let digest = sha256(der);
        let b64 = encode_base64(&digest);
        let presented = alloc::format!("sha256/{b64}");
        assert_eq!(verify_spki_pin(&pin, &presented), Ok(()), "base64 pin accepted");
    }

    #[test]
    fn different_certificate_is_rejected() {
        let pin = spki_fingerprint(b"certificate-der");
        let other = spki_fingerprint(b"other-der");
        assert_eq!(verify_spki_pin(&pin, &other), Err(CryptoError::PinMismatch));
    }

    #[test]
    fn malformed_pins_are_rejected() {
        let pin = spki_fingerprint(b"certificate-der");
        assert_eq!(
            verify_spki_pin(&pin, "sha256/short"),
            Err(CryptoError::InvalidLength)
        );
        assert_eq!(
            verify_spki_pin("md5/00", &pin),
            Err(CryptoError::InvalidLength)
        );
    }
}
