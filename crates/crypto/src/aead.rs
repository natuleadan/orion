//! Versioned authenticated encryption (`0x01` direct, `0x02` KEK/DEK envelope).

use alloc::vec::Vec;
use core::fmt;

use crate::aad::build_envelope_aad;
use crate::chacha20_poly1305::{xchacha20_poly1305_open_in_place, xchacha20_poly1305_seal_in_place};
use crate::ct::{SecretBytes, zeroize_slice};
use crate::error::CryptoError;

#[path = "key_management.rs"]
pub mod key_management;

pub use key_management::{DekInput, KeyManagementPort, StaticKeyManagement};

/// Envelope wire format version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[non_exhaustive]
pub enum EnvelopeVersion {
    /// Direct `XChaCha20-Poly1305`: `0x01 || key_id(4B BE) || nonce(24B) || ct || tag(16B)`.
    V1 = 0x01,
    /// KEK/DEK envelope: `0x02 || kek_id(4B BE) || wrapped_dek_len(2B BE) || wrapped_dek || nonce(24B) || ct || tag(16B)`.
    V2 = 0x02,
}

impl EnvelopeVersion {
    /// Parses a wire version byte.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::UnsupportedVersion`] for unknown version bytes.
    pub const fn from_byte(byte: u8) -> Result<Self, CryptoError> {
        match byte {
            0x01 => Ok(Self::V1),
            0x02 => Ok(Self::V2),
            other => Err(CryptoError::UnsupportedVersion(other)),
        }
    }

    /// Returns the wire version byte.
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::V1 => 0x01,
            Self::V2 => 0x02,
        }
    }
}

const NONCE_LEN: usize = 24;

/// AAD binding request whole-body encryption envelopes (extractor side).
///
/// Direction-separated from the response AAD so a captured envelope
/// from one direction never opens as the other under a shared key.
pub const BODY_ENCRYPTION_REQUEST_AAD: &[u8] = b"orion-body-encryption-request-v1";

/// AAD binding response whole-body encryption envelopes (interceptor side).
pub const BODY_ENCRYPTION_RESPONSE_AAD: &[u8] = b"orion-body-encryption-response-v1";

const TAG_LEN: usize = 16;
const V1_HEADER_LEN: usize = 1 + 4 + NONCE_LEN;
const V2_PREFIX_LEN: usize = 1 + 4 + 2;
const WRAPPED_DEK_LEN: usize = NONCE_LEN + 32 + TAG_LEN;

/// Extra bytes a v2 envelope adds over its plaintext (prefix, wrapped
/// DEK, payload nonce, and tag). Size caps for envelopes must add
/// this to the plaintext cap they intend to admit.
pub const ENVELOPE_V2_OVERHEAD: usize =
    V2_PREFIX_LEN + WRAPPED_DEK_LEN + NONCE_LEN + TAG_LEN;

/// Versioned AEAD cipher with key rotation and downgrade protection.
///
/// All key material is stored in [`SecretBytes<32>`], redacted in `Debug`, and
/// zeroized on `Drop`.
///
/// # Examples
///
/// ```
/// use orion_crypto::{AadBuilder, AeadCipher, SecretBytes};
///
/// let cipher = AeadCipher::new(1, SecretBytes::new([0x11_u8; 32]));
/// let mut aad = AadBuilder::new();
/// aad.push_segment(b"tenant-a").unwrap();
///
/// let blob = cipher.seal_v1(&[0x22_u8; 24], aad.as_bytes(), b"hello").unwrap();
/// let pt = cipher.open(aad.as_bytes(), &blob).unwrap();
/// assert_eq!(pt, b"hello");
/// ```
pub struct AeadCipher {
    active_key_id: u32,
    active_key: SecretBytes<32>,
    previous_keys: Vec<(u32, SecretBytes<32>)>,
    min_accepted_key_id: u32,
}

impl AeadCipher {
    /// Creates an `AeadCipher` with an active 256-bit key.
    pub const fn new(active_key_id: u32, active_key: SecretBytes<32>) -> Self {
        Self {
            active_key_id,
            active_key,
            previous_keys: Vec::new(),
            min_accepted_key_id: 0,
        }
    }

    /// Adds a previous key for decryption during key rotation.
    #[must_use]
    pub fn with_previous_key(mut self, key_id: u32, key: SecretBytes<32>) -> Self {
        self.previous_keys.push((key_id, key));
        self
    }

    /// Sets the minimum accepted `key_id` to reject downgrade attacks.
    #[must_use]
    pub const fn with_min_accepted_key_id(mut self, minimum: u32) -> Self {
        self.min_accepted_key_id = minimum;
        self
    }

    /// Returns the active key identifier.
    pub const fn active_key_id(&self) -> u32 {
        self.active_key_id
    }

    /// Builds a cipher bound to the active wrapping key of `provider`.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::KeyMismatch`] if that key cannot be resolved.
    pub fn from_port(provider: &impl KeyManagementPort) -> Result<Self, CryptoError> {
        let key_id = provider.active_key_id();
        let key = provider.resolve_kek(key_id)?.clone();
        Ok(Self::new(key_id, key))
    }

    /// Encrypts `plaintext` using version `0x01` (`XChaCha20-Poly1305`).
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::AadOverflow`] if `aad` exceeds `u32::MAX` bytes.
    pub fn seal_v1(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let bound_aad = build_envelope_aad(EnvelopeVersion::V1.as_u8(), self.active_key_id, nonce, aad)?;
        let mut out = Vec::with_capacity(V1_HEADER_LEN + plaintext.len() + TAG_LEN);
        out.push(EnvelopeVersion::V1.as_u8());
        out.extend_from_slice(&self.active_key_id.to_be_bytes());
        out.extend_from_slice(nonce);
        out.extend_from_slice(plaintext);

        let tag = self.active_key.with_exposed(|key| {
            xchacha20_poly1305_seal_in_place(key, nonce, &bound_aad, &mut out[V1_HEADER_LEN..])
        });
        out.extend_from_slice(&tag);
        Ok(out)
    }

    /// Encrypts `plaintext` using version `0x02` (KEK/DEK envelope encryption).
    ///
    /// `wrap_nonce` wraps `dek` under the active KEK, while `payload_nonce`
    /// encrypts `plaintext` under `dek`.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::AadOverflow`] if `aad` exceeds `u32::MAX` bytes.
    pub fn seal_v2(
        &self,
        dek: &SecretBytes<32>,
        wrap_nonce: &[u8; NONCE_LEN],
        payload_nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let mut wrapped_dek = Vec::with_capacity(WRAPPED_DEK_LEN);
        wrapped_dek.extend_from_slice(wrap_nonce);
        let mut dek_buf = [0_u8; 32];
        dek.copy_into(&mut dek_buf);
        let wrap_aad = build_envelope_aad(EnvelopeVersion::V2.as_u8(), self.active_key_id, wrap_nonce, b"dek-wrap")?;
        let wrap_tag = self.active_key.with_exposed(|kek| {
            xchacha20_poly1305_seal_in_place(kek, wrap_nonce, &wrap_aad, &mut dek_buf)
        });
        wrapped_dek.extend_from_slice(&dek_buf);
        zeroize_slice(&mut dek_buf);
        wrapped_dek.extend_from_slice(&wrap_tag);

        let wrapped_len = u16::try_from(wrapped_dek.len()).map_err(|_overflow| CryptoError::InvalidWrappedKey)?;
        let bound_aad = build_envelope_aad(
            EnvelopeVersion::V2.as_u8(),
            self.active_key_id,
            payload_nonce,
            aad,
        )?;

        let header_len = V2_PREFIX_LEN + wrapped_dek.len() + NONCE_LEN;
        let mut out = Vec::with_capacity(header_len + plaintext.len() + TAG_LEN);
        out.push(EnvelopeVersion::V2.as_u8());
        out.extend_from_slice(&self.active_key_id.to_be_bytes());
        out.extend_from_slice(&wrapped_len.to_be_bytes());
        out.extend_from_slice(&wrapped_dek);
        out.extend_from_slice(payload_nonce);
        out.extend_from_slice(plaintext);

        let tag = dek.with_exposed(|dek_raw| {
            xchacha20_poly1305_seal_in_place(dek_raw, payload_nonce, &bound_aad, &mut out[header_len..])
        });
        out.extend_from_slice(&tag);
        Ok(out)
    }

    /// Seals a `0x02` envelope with a data key supplied by `provider`.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::KeyMismatch`] when the provider and cipher disagree
    /// on the active key id, or any error from [`KeyManagementPort::derive_dek`].
    pub fn seal_v2_with_port(
        &self,
        provider: &impl KeyManagementPort,
        input: DekInput<'_>,
        wrap_nonce: &[u8; NONCE_LEN],
        payload_nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let provider_id = provider.active_key_id();
        if provider_id != self.active_key_id {
            return Err(CryptoError::KeyMismatch {
                expected: self.active_key_id,
                actual: provider_id,
            });
        }
        let dek = provider.derive_dek(input)?;
        self.seal_v2(&dek, wrap_nonce, payload_nonce, aad, plaintext)
    }

    /// Decrypts a versioned `0x01` or `0x02` envelope and verifies authenticity.
    ///
    /// # Errors
    ///
    /// Returns:
    /// - [`CryptoError::InvalidCiphertext`] if the envelope is truncated or malformed
    /// - [`CryptoError::UnsupportedVersion`] if the version byte is unknown
    /// - [`CryptoError::DowngradeRejected`] if `key_id < min_accepted_key_id`
    /// - [`CryptoError::KeyMismatch`] if `key_id` is not active or registered
    /// - [`CryptoError::InvalidWrappedKey`] if the `0x02` DEK fails to unwrap
    /// - [`CryptoError::InvalidTag`] if payload authentication fails
    pub fn open(&self, aad: &[u8], envelope: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let Some(&version_byte) = envelope.first() else {
            return Err(CryptoError::InvalidCiphertext);
        };
        let version = EnvelopeVersion::from_byte(version_byte)?;
        match version {
            EnvelopeVersion::V1 => self.open_v1(aad, envelope),
            EnvelopeVersion::V2 => self.open_v2(aad, envelope),
        }
    }

    /// Checks whether an envelope was sealed with an older key or version and
    /// should be re-encrypted under `active_key_id`.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidCiphertext`] or [`CryptoError::UnsupportedVersion`]
    /// if the envelope header cannot be parsed.
    pub fn needs_reencrypt(&self, envelope: &[u8]) -> Result<bool, CryptoError> {
        let (version, key_id) = key_management::parse_envelope_header(envelope)?;
        Ok(key_id != self.active_key_id || version != EnvelopeVersion::V2)
    }

    fn resolve_key(&self, key_id: u32) -> Result<&SecretBytes<32>, CryptoError> {
        if key_id < self.min_accepted_key_id {
            return Err(CryptoError::DowngradeRejected {
                minimum: self.min_accepted_key_id,
                actual: key_id,
            });
        }
        if key_id == self.active_key_id {
            return Ok(&self.active_key);
        }
        for (id, key) in &self.previous_keys {
            if *id == key_id {
                return Ok(key);
            }
        }
        Err(CryptoError::KeyMismatch {
            expected: self.active_key_id,
            actual: key_id,
        })
    }

    fn open_v1(&self, aad: &[u8], envelope: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if envelope.len() < V1_HEADER_LEN + TAG_LEN {
            return Err(CryptoError::InvalidCiphertext);
        }
        let key_id = u32::from_be_bytes([envelope[1], envelope[2], envelope[3], envelope[4]]);
        let key = self.resolve_key(key_id)?;

        let mut nonce = [0_u8; NONCE_LEN];
        nonce.copy_from_slice(&envelope[5..V1_HEADER_LEN]);

        let ct_and_tag = &envelope[V1_HEADER_LEN..];
        let tag_offset = ct_and_tag.len() - TAG_LEN;
        let mut pt = ct_and_tag[..tag_offset].to_vec();
        let mut tag = [0_u8; TAG_LEN];
        tag.copy_from_slice(&ct_and_tag[tag_offset..]);

        let bound_aad = build_envelope_aad(EnvelopeVersion::V1.as_u8(), key_id, &nonce, aad)?;
        key.with_exposed(|raw| xchacha20_poly1305_open_in_place(raw, &nonce, &bound_aad, &mut pt, &tag))?;
        Ok(pt)
    }

    fn open_v2(&self, aad: &[u8], envelope: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if envelope.len() < V2_PREFIX_LEN {
            return Err(CryptoError::InvalidCiphertext);
        }
        let kek_id = u32::from_be_bytes([envelope[1], envelope[2], envelope[3], envelope[4]]);
        let kek = self.resolve_key(kek_id)?;
        let wrapped_len = usize::from(u16::from_be_bytes([envelope[5], envelope[6]]));
        if wrapped_len != WRAPPED_DEK_LEN {
            return Err(CryptoError::InvalidWrappedKey);
        }

        let min_total = V2_PREFIX_LEN + wrapped_len + NONCE_LEN + TAG_LEN;
        if envelope.len() < min_total {
            return Err(CryptoError::InvalidCiphertext);
        }

        let wrapped_slice = &envelope[V2_PREFIX_LEN..V2_PREFIX_LEN + wrapped_len];
        let mut wrap_nonce = [0_u8; NONCE_LEN];
        wrap_nonce.copy_from_slice(&wrapped_slice[..NONCE_LEN]);
        let mut dek_buf = [0_u8; 32];
        dek_buf.copy_from_slice(&wrapped_slice[NONCE_LEN..NONCE_LEN + 32]);
        let mut wrap_tag = [0_u8; TAG_LEN];
        wrap_tag.copy_from_slice(&wrapped_slice[NONCE_LEN + 32..]);

        let wrap_aad = build_envelope_aad(EnvelopeVersion::V2.as_u8(), kek_id, &wrap_nonce, b"dek-wrap")?;
        let unwrap_res = kek.with_exposed(|raw_kek| {
            xchacha20_poly1305_open_in_place(raw_kek, &wrap_nonce, &wrap_aad, &mut dek_buf, &wrap_tag)
        });
        if unwrap_res.is_err() {
            zeroize_slice(&mut dek_buf);
            return Err(CryptoError::InvalidWrappedKey);
        }
        let dek = SecretBytes::new(dek_buf);
        zeroize_slice(&mut dek_buf);

        let nonce_start = V2_PREFIX_LEN + wrapped_len;
        let mut payload_nonce = [0_u8; NONCE_LEN];
        payload_nonce.copy_from_slice(&envelope[nonce_start..nonce_start + NONCE_LEN]);

        let ct_and_tag = &envelope[nonce_start + NONCE_LEN..];
        let tag_offset = ct_and_tag.len() - TAG_LEN;
        let mut pt = ct_and_tag[..tag_offset].to_vec();
        let mut tag = [0_u8; TAG_LEN];
        tag.copy_from_slice(&ct_and_tag[tag_offset..]);

        let bound_aad = build_envelope_aad(EnvelopeVersion::V2.as_u8(), kek_id, &payload_nonce, aad)?;
        dek.with_exposed(|raw_dek| {
            xchacha20_poly1305_open_in_place(raw_dek, &payload_nonce, &bound_aad, &mut pt, &tag)
        })?;
        Ok(pt)
    }
}

impl fmt::Debug for AeadCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AeadCipher")
            .field("active_key_id", &self.active_key_id)
            .field("active_key", &self.active_key)
            .field("previous_keys_count", &self.previous_keys.len())
            .field("min_accepted_key_id", &self.min_accepted_key_id)
            .finish()
    }
}

/// Deterministic fuzzing entry point for arbitrary envelope and primitive inputs.
///
/// Never panics on malformed input; intended for fuzz targets and corpus replay.
pub fn fuzz_parse(data: &[u8]) {
    let cipher = AeadCipher::new(2, SecretBytes::new([0x42_u8; 32]))
        .with_previous_key(1, SecretBytes::new([0x24_u8; 32]))
        .with_min_accepted_key_id(1);
    let _ = cipher.open(b"fuzz-aad", data);
    let _ = cipher.needs_reencrypt(data);

    let mut aad = crate::aad::AadBuilder::new();
    let _ = aad.push_segment(data);

    let mut chain = crate::sha2::DigestChain::new();
    let head = chain.append(data);
    let _ = crate::sha2::DigestChain::verify_all([0_u8; 32], [data], head);

    let _ = crate::hmac::hmac_sha256(b"fuzz-key", data);
    let _ = crate::rfc_compat::sha1(data);
}
