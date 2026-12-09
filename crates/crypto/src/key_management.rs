//! Local key-management port and deterministic in-memory adapter.
//!
//! Wrapping keys and data keys resolve without an external service, network
//! transport, or entropy source.

use crate::aead::EnvelopeVersion;
use crate::ct::{SecretBytes, zeroize_slice};
use crate::error::CryptoError;
use crate::hmac::hkdf_sha256;

/// Inputs for a deterministic data-encryption key derivation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DekInput<'a> {
    domain: &'a [u8],
    sequence: u64,
}

impl<'a> DekInput<'a> {
    /// Creates a derivation input from a domain label and a record sequence.
    #[must_use]
    pub const fn new(domain: &'a [u8], sequence: u64) -> Self {
        Self { domain, sequence }
    }
}

/// Port for key resolution and envelope re-encryption policy.
///
/// Implementations are local and side-effect free; the trait is object-safe
/// so adapters can be passed as `&dyn KeyManagementPort`.
pub trait KeyManagementPort {
    /// Returns the identifier of the active wrapping key.
    #[must_use]
    fn active_key_id(&self) -> u32;

    /// Resolves the wrapping key registered under `key_id`.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::KeyMismatch`] when `key_id` is not registered.
    fn resolve_kek(&self, key_id: u32) -> Result<&SecretBytes<32>, CryptoError>;

    /// Derives a data-encryption key from `input`.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidLength`] when the derivation output is invalid.
    fn derive_dek(&self, input: DekInput<'_>) -> Result<SecretBytes<32>, CryptoError>;

    /// Reports whether `envelope` must be resealed under the active key and version.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidCiphertext`] or [`CryptoError::UnsupportedVersion`]
    /// when the envelope header is malformed.
    fn needs_reencrypt(&self, envelope: &[u8]) -> Result<bool, CryptoError>;
}

/// Deterministic adapter holding one wrapping key in process memory.
///
/// # Examples
///
/// ```
/// # fn main() -> Result<(), orion_crypto::CryptoError> {
/// use orion_crypto::aead::{DekInput, KeyManagementPort, StaticKeyManagement};
/// use orion_crypto::SecretBytes;
///
/// let port = StaticKeyManagement::new(7, SecretBytes::new([0x11_u8; 32]));
/// let first = port.derive_dek(DekInput::new(b"tenant", 1))?;
/// let second = port.derive_dek(DekInput::new(b"tenant", 1))?;
/// first.with_exposed(|a| second.with_exposed(|b| assert_eq!(a, b)));
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct StaticKeyManagement {
    active_key_id: u32,
    kek: SecretBytes<32>,
}

impl StaticKeyManagement {
    /// Creates an adapter with `kek` as the active wrapping key.
    #[must_use]
    pub const fn new(active_key_id: u32, kek: SecretBytes<32>) -> Self {
        Self { active_key_id, kek }
    }
}

impl KeyManagementPort for StaticKeyManagement {
    fn active_key_id(&self) -> u32 {
        self.active_key_id
    }

    fn resolve_kek(&self, key_id: u32) -> Result<&SecretBytes<32>, CryptoError> {
        if key_id == self.active_key_id {
            Ok(&self.kek)
        } else {
            Err(CryptoError::KeyMismatch {
                expected: self.active_key_id,
                actual: key_id,
            })
        }
    }

    fn derive_dek(&self, input: DekInput<'_>) -> Result<SecretBytes<32>, CryptoError> {
        let mut raw = [0_u8; 32];
        let derived = self.kek.with_exposed(|kek| {
            hkdf_sha256(input.domain, kek, &input.sequence.to_be_bytes(), &mut raw)
        });
        let dek = SecretBytes::new(raw);
        zeroize_slice(&mut raw);
        derived?;
        Ok(dek)
    }

    fn needs_reencrypt(&self, envelope: &[u8]) -> Result<bool, CryptoError> {
        let (version, key_id) = parse_envelope_header(envelope)?;
        Ok(key_id != self.active_key_id || version != EnvelopeVersion::V2)
    }
}

/// Parses the version and key-id prefix shared by both envelope versions.
pub(crate) fn parse_envelope_header(envelope: &[u8]) -> Result<(EnvelopeVersion, u32), CryptoError> {
    if envelope.len() < 5 {
        return Err(CryptoError::InvalidCiphertext);
    }
    let version = EnvelopeVersion::from_byte(envelope[0])?;
    let key_id = u32::from_be_bytes([envelope[1], envelope[2], envelope[3], envelope[4]]);
    Ok((version, key_id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aead::AeadCipher;

    fn port() -> StaticKeyManagement {
        StaticKeyManagement::new(7, SecretBytes::new([0x33_u8; 32]))
    }

    #[test]
    fn static_adapter_seals_v2_and_drives_reencrypt_policy() {
        let provider = port();
        let cipher = AeadCipher::from_port(&provider).expect("cipher from port");
        let dek = provider.derive_dek(DekInput::new(b"tenant-a", 1)).expect("dek");
        let wrap_nonce = [0x09_u8; 24];
        let payload_nonce = [0x0a_u8; 24];

        let envelope = cipher
            .seal_v2_with_port(
                &provider,
                DekInput::new(b"tenant-a", 1),
                &wrap_nonce,
                &payload_nonce,
                b"ctx",
                b"payload",
            )
            .expect("seal v2 via port");
        assert_eq!(cipher.open(b"ctx", &envelope).expect("open"), b"payload");
        assert!(!provider.needs_reencrypt(&envelope).expect("current"));
        assert!(!cipher.needs_reencrypt(&envelope).expect("current cipher"));

        let again = provider.derive_dek(DekInput::new(b"tenant-a", 1)).expect("repeat");
        dek.with_exposed(|left| again.with_exposed(|right| assert_eq!(left, right)));

        let legacy = AeadCipher::new(1, SecretBytes::new([0x11_u8; 32]));
        let old_envelope = legacy.seal_v1(&wrap_nonce, b"ctx", b"old").expect("legacy seal");
        assert!(provider.needs_reencrypt(&old_envelope).expect("legacy"));
        assert!(cipher.needs_reencrypt(&old_envelope).expect("legacy cipher"));
    }

    #[test]
    fn port_is_object_safe_and_failures_are_typed() {
        fn accepts_dyn(_: &dyn KeyManagementPort) {}
        let provider = port();
        accepts_dyn(&provider);
        assert_eq!(
            provider.resolve_kek(8).map(|_| ()),
            Err(CryptoError::KeyMismatch { expected: 7, actual: 8 })
        );
        assert_eq!(
            provider.needs_reencrypt(&[0_u8; 4]),
            Err(CryptoError::InvalidCiphertext)
        );
        assert_eq!(
            provider.needs_reencrypt(&[0xff_u8; 5]),
            Err(CryptoError::UnsupportedVersion(0xff))
        );
    }

    #[test]
    fn cipher_rejects_a_provider_with_a_different_active_key() {
        let provider = port();
        let cipher = AeadCipher::new(8, SecretBytes::new([0x44_u8; 32]));
        let result = cipher.seal_v2_with_port(
            &provider,
            DekInput::new(b"tenant-a", 1),
            &[0_u8; 24],
            &[1_u8; 24],
            b"ctx",
            b"payload",
        );
        assert_eq!(result, Err(CryptoError::KeyMismatch { expected: 8, actual: 7 }));
    }
}
