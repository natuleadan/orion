//! HMAC-SHA256 and HKDF-SHA256 (RFC 2104 / RFC 5869).

use core::fmt;

use crate::ct::{ct_eq, zeroize_slice};
use crate::error::CryptoError;
use crate::sha2::{Sha256Hasher, sha256};
use crate::sha512::{Sha384Hasher, Sha512Hasher, sha384, sha512};

const BLOCK_SIZE: usize = 64;
const BLOCK_SIZE_512: usize = 128;

/// Incremental HMAC-SHA256 authenticator with redacted `Debug` and zeroizing `Drop`.
///
/// # Examples
///
/// ```
/// use orion_crypto::{HmacSha256, verify_hmac_sha256};
///
/// let mut mac = HmacSha256::new(b"secret-key");
/// mac.update(b"payload");
/// let tag = mac.finalize();
/// assert!(verify_hmac_sha256(b"secret-key", b"payload", &tag));
/// ```
pub struct HmacSha256 {
    inner: Sha256Hasher,
    outer_pad: [u8; BLOCK_SIZE],
}

impl HmacSha256 {
    /// Initializes an HMAC-SHA256 state from `key`.
    pub fn new(key: &[u8]) -> Self {
        let mut normalized = [0_u8; BLOCK_SIZE];
        if key.len() > BLOCK_SIZE {
            let hashed = sha256(key);
            normalized[..32].copy_from_slice(&hashed);
        } else {
            normalized[..key.len()].copy_from_slice(key);
        }

        let mut inner_pad = [0x36_u8; BLOCK_SIZE];
        let mut outer_pad = [0x5c_u8; BLOCK_SIZE];
        for i in 0..BLOCK_SIZE {
            inner_pad[i] ^= normalized[i];
            outer_pad[i] ^= normalized[i];
        }
        zeroize_slice(&mut normalized);

        let mut inner = Sha256Hasher::new();
        inner.update(&inner_pad);
        zeroize_slice(&mut inner_pad);

        Self { inner, outer_pad }
    }

    /// Appends message bytes to the MAC computation.
    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    /// Finalizes the MAC and returns the 32-byte tag.
    pub fn finalize(mut self) -> [u8; 32] {
        let inner_hash = self.inner.finalize();
        let mut outer = Sha256Hasher::new();
        outer.update(&self.outer_pad);
        outer.update(&inner_hash);
        zeroize_slice(&mut self.outer_pad);
        outer.finalize()
    }
}

impl fmt::Debug for HmacSha256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HmacSha256([REDACTED])")
    }
}

impl Drop for HmacSha256 {
    fn drop(&mut self) {
        zeroize_slice(&mut self.outer_pad);
    }
}

/// Computes `HMAC-SHA256(key, data)` in one shot.
///
/// # Examples
///
/// ```
/// use orion_crypto::{hmac_sha256, verify_hmac_sha256};
///
/// let tag = hmac_sha256(b"key", b"message");
/// assert!(verify_hmac_sha256(b"key", b"message", &tag));
/// ```
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new(key);
    mac.update(data);
    mac.finalize()
}

/// Verifies an `HMAC-SHA256` tag in constant time.
pub fn verify_hmac_sha256(key: &[u8], data: &[u8], expected_tag: &[u8; 32]) -> bool {
    let computed = hmac_sha256(key, data);
    ct_eq(&computed, expected_tag)
}

/// RFC 5869 `HKDF-Extract` using SHA-256.
pub fn hkdf_sha256_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let zero_salt = [0_u8; 32];
    let effective_salt = if salt.is_empty() { &zero_salt[..] } else { salt };
    hmac_sha256(effective_salt, ikm)
}

/// RFC 5869 `HKDF-Expand` using SHA-256.
///
/// # Errors
///
/// Returns [`CryptoError::InvalidLength`] if `okm.len() > 255 * 32`.
pub fn hkdf_sha256_expand(prk: &[u8; 32], info: &[u8], okm: &mut [u8]) -> Result<(), CryptoError> {
    if okm.len() > 255 * 32 {
        return Err(CryptoError::InvalidLength);
    }
    let mut t = [0_u8; 32];
    let mut has_prev = false;
    let mut counter: u8 = 1;

    for chunk in okm.chunks_mut(32) {
        let mut mac = HmacSha256::new(prk);
        if has_prev {
            mac.update(&t);
        }
        mac.update(info);
        mac.update(&[counter]);
        t = mac.finalize();
        has_prev = true;
        counter = counter.wrapping_add(1);
        chunk.copy_from_slice(&t[..chunk.len()]);
    }
    zeroize_slice(&mut t);
    Ok(())
}

/// RFC 5869 `HKDF-SHA256` extract-and-expand in one shot.
///
/// # Errors
///
/// Returns [`CryptoError::InvalidLength`] if `okm.len() > 255 * 32`.
///
/// # Examples
///
/// ```
/// use orion_crypto::hkdf_sha256;
///
/// let mut okm = [0_u8; 32];
/// assert!(hkdf_sha256(b"salt", b"ikm", b"info", &mut okm).is_ok());
/// ```
pub fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[u8], okm: &mut [u8]) -> Result<(), CryptoError> {
    let mut prk = hkdf_sha256_extract(salt, ikm);
    let res = hkdf_sha256_expand(&prk, info, okm);
    zeroize_slice(&mut prk);
    res
}

/// Incremental HMAC-SHA384 authenticator with redacted `Debug` and zeroizing `Drop`.
pub struct HmacSha384 {
    inner: Sha384Hasher,
    outer_pad: [u8; BLOCK_SIZE_512],
}

impl HmacSha384 {
    /// Initializes an HMAC-SHA384 state from `key`.
    pub fn new(key: &[u8]) -> Self {
        let mut normalized = [0_u8; BLOCK_SIZE_512];
        if key.len() > BLOCK_SIZE_512 {
            let hashed = sha384(key);
            normalized[..48].copy_from_slice(&hashed);
        } else {
            normalized[..key.len()].copy_from_slice(key);
        }
        let mut inner_pad = [0x36_u8; BLOCK_SIZE_512];
        let mut outer_pad = [0x5c_u8; BLOCK_SIZE_512];
        for i in 0..BLOCK_SIZE_512 {
            inner_pad[i] ^= normalized[i];
            outer_pad[i] ^= normalized[i];
        }
        zeroize_slice(&mut normalized);
        let mut inner = Sha384Hasher::new();
        inner.update(&inner_pad);
        zeroize_slice(&mut inner_pad);
        Self { inner, outer_pad }
    }

    /// Appends message bytes to the MAC computation.
    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    /// Finalizes the MAC and returns the 48-byte tag.
    pub fn finalize(mut self) -> [u8; 48] {
        let inner_hash = self.inner.finalize();
        let mut outer = Sha384Hasher::new();
        outer.update(&self.outer_pad);
        outer.update(&inner_hash);
        zeroize_slice(&mut self.outer_pad);
        outer.finalize()
    }
}

impl fmt::Debug for HmacSha384 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HmacSha384([REDACTED])")
    }
}

impl Drop for HmacSha384 {
    fn drop(&mut self) {
        zeroize_slice(&mut self.outer_pad);
    }
}

/// Computes `HMAC-SHA384(key, data)` in one shot.
pub fn hmac_sha384(key: &[u8], data: &[u8]) -> [u8; 48] {
    let mut mac = HmacSha384::new(key);
    mac.update(data);
    mac.finalize()
}

/// Verifies an `HMAC-SHA384` tag in constant time.
pub fn verify_hmac_sha384(key: &[u8], data: &[u8], expected_tag: &[u8; 48]) -> bool {
    let computed = hmac_sha384(key, data);
    ct_eq(&computed, expected_tag)
}

/// Incremental HMAC-SHA512 authenticator with redacted `Debug` and zeroizing `Drop`.
pub struct HmacSha512 {
    inner: Sha512Hasher,
    outer_pad: [u8; BLOCK_SIZE_512],
}

impl HmacSha512 {
    /// Initializes an HMAC-SHA512 state from `key`.
    pub fn new(key: &[u8]) -> Self {
        let mut normalized = [0_u8; BLOCK_SIZE_512];
        if key.len() > BLOCK_SIZE_512 {
            let hashed = sha512(key);
            normalized[..64].copy_from_slice(&hashed);
        } else {
            normalized[..key.len()].copy_from_slice(key);
        }
        let mut inner_pad = [0x36_u8; BLOCK_SIZE_512];
        let mut outer_pad = [0x5c_u8; BLOCK_SIZE_512];
        for i in 0..BLOCK_SIZE_512 {
            inner_pad[i] ^= normalized[i];
            outer_pad[i] ^= normalized[i];
        }
        zeroize_slice(&mut normalized);
        let mut inner = Sha512Hasher::new();
        inner.update(&inner_pad);
        zeroize_slice(&mut inner_pad);
        Self { inner, outer_pad }
    }

    /// Appends message bytes to the MAC computation.
    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    /// Finalizes the MAC and returns the 64-byte tag.
    pub fn finalize(mut self) -> [u8; 64] {
        let inner_hash = self.inner.finalize();
        let mut outer = Sha512Hasher::new();
        outer.update(&self.outer_pad);
        outer.update(&inner_hash);
        zeroize_slice(&mut self.outer_pad);
        outer.finalize()
    }
}

impl fmt::Debug for HmacSha512 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HmacSha512([REDACTED])")
    }
}

impl Drop for HmacSha512 {
    fn drop(&mut self) {
        zeroize_slice(&mut self.outer_pad);
    }
}

/// Computes `HMAC-SHA512(key, data)` in one shot.
pub fn hmac_sha512(key: &[u8], data: &[u8]) -> [u8; 64] {
    let mut mac = HmacSha512::new(key);
    mac.update(data);
    mac.finalize()
}

/// Verifies an `HMAC-SHA512` tag in constant time.
pub fn verify_hmac_sha512(key: &[u8], data: &[u8], expected_tag: &[u8; 64]) -> bool {
    let computed = hmac_sha512(key, data);
    ct_eq(&computed, expected_tag)
}
