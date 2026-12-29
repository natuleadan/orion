//! RFC 5869 HKDF-SHA384 and HKDF-SHA512 key derivation (`#![no_std]`, zero alloc).

use crate::ct::zeroize_slice;
use crate::error::CryptoError;
use crate::hmac::{HmacSha384, HmacSha512, hmac_sha384, hmac_sha512};

/// RFC 5869 `HKDF-Extract` using SHA-384.
#[must_use]
pub fn hkdf_sha384_extract(salt: &[u8], ikm: &[u8]) -> [u8; 48] {
    let zero_salt = [0_u8; 48];
    let effective_salt = if salt.is_empty() { &zero_salt[..] } else { salt };
    hmac_sha384(effective_salt, ikm)
}

/// RFC 5869 `HKDF-Expand` using SHA-384.
///
/// # Errors
///
/// Returns [`CryptoError::InvalidLength`] if `okm.len() > 255 * 48`.
pub fn hkdf_sha384_expand(prk: &[u8; 48], info: &[u8], okm: &mut [u8]) -> Result<(), CryptoError> {
    if okm.len() > 255 * 48 {
        return Err(CryptoError::InvalidLength);
    }
    let mut block = [0_u8; 48];
    let mut has_prev = false;
    let mut counter: u8 = 1;

    for chunk in okm.chunks_mut(48) {
        let mut mac = HmacSha384::new(prk);
        if has_prev {
            mac.update(&block);
        }
        mac.update(info);
        mac.update(&[counter]);
        block = mac.finalize();
        has_prev = true;
        counter = counter.wrapping_add(1);
        chunk.copy_from_slice(&block[..chunk.len()]);
    }
    zeroize_slice(&mut block);
    Ok(())
}

/// RFC 5869 `HKDF-SHA384` extract-and-expand in one shot, zeroizing the intermediate PRK.
///
/// # Errors
///
/// Returns [`CryptoError::InvalidLength`] if `okm.len() > 255 * 48`.
pub fn hkdf_sha384(salt: &[u8], ikm: &[u8], info: &[u8], okm: &mut [u8]) -> Result<(), CryptoError> {
    let mut prk = hkdf_sha384_extract(salt, ikm);
    let res = hkdf_sha384_expand(&prk, info, okm);
    zeroize_slice(&mut prk);
    res
}

/// RFC 5869 `HKDF-Extract` using SHA-512.
#[must_use]
pub fn hkdf_sha512_extract(salt: &[u8], ikm: &[u8]) -> [u8; 64] {
    let zero_salt = [0_u8; 64];
    let effective_salt = if salt.is_empty() { &zero_salt[..] } else { salt };
    hmac_sha512(effective_salt, ikm)
}

/// RFC 5869 `HKDF-Expand` using SHA-512.
///
/// # Errors
///
/// Returns [`CryptoError::InvalidLength`] if `okm.len() > 255 * 64`.
pub fn hkdf_sha512_expand(prk: &[u8; 64], info: &[u8], okm: &mut [u8]) -> Result<(), CryptoError> {
    if okm.len() > 255 * 64 {
        return Err(CryptoError::InvalidLength);
    }
    let mut block = [0_u8; 64];
    let mut has_prev = false;
    let mut counter: u8 = 1;

    for chunk in okm.chunks_mut(64) {
        let mut mac = HmacSha512::new(prk);
        if has_prev {
            mac.update(&block);
        }
        mac.update(info);
        mac.update(&[counter]);
        block = mac.finalize();
        has_prev = true;
        counter = counter.wrapping_add(1);
        chunk.copy_from_slice(&block[..chunk.len()]);
    }
    zeroize_slice(&mut block);
    Ok(())
}

/// RFC 5869 `HKDF-SHA512` extract-and-expand in one shot, zeroizing the intermediate PRK.
///
/// # Errors
///
/// Returns [`CryptoError::InvalidLength`] if `okm.len() > 255 * 64`.
pub fn hkdf_sha512(salt: &[u8], ikm: &[u8], info: &[u8], okm: &mut [u8]) -> Result<(), CryptoError> {
    let mut prk = hkdf_sha512_extract(salt, ikm);
    let res = hkdf_sha512_expand(&prk, info, okm);
    zeroize_slice(&mut prk);
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::CryptoError;

    #[test]
    fn hkdf_384_and_512_derive_and_enforce_rfc5869_length_caps() {
        let ikm = [0x0b_u8; 22];
        let salt = [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c];
        let info = [0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9];
        let mut okm384 = [0_u8; 48];
        hkdf_sha384(&salt, &ikm, &info, &mut okm384).expect("hkdf384");
        assert_eq!(
            okm384,
            [
                0x9b, 0x50, 0x97, 0xa8, 0x60, 0x38, 0xb8, 0x05, 0x30, 0x90, 0x76, 0xa4, 0x4b, 0x3a, 0x9f, 0x38,
                0x06, 0x3e, 0x25, 0xb5, 0x16, 0xdc, 0xbf, 0x36, 0x9f, 0x39, 0x4c, 0xfa, 0xb4, 0x36, 0x85, 0xf7,
                0x48, 0xb6, 0x45, 0x77, 0x63, 0xe4, 0xf0, 0x20, 0x4f, 0xc5, 0xd9, 0x5d, 0x1d, 0xa3, 0xe6, 0x25,
            ]
        );

        let mut okm512 = [0_u8; 64];
        hkdf_sha512(&salt, &ikm, &info, &mut okm512).expect("hkdf512");
        assert_eq!(
            okm512,
            [
                0x83, 0x23, 0x90, 0x08, 0x6c, 0xda, 0x71, 0xfb, 0x47, 0x62, 0x5b, 0xb5, 0xce, 0xb1, 0x68, 0xe4,
                0xc8, 0xe2, 0x6a, 0x1a, 0x16, 0xed, 0x34, 0xd9, 0xfc, 0x7f, 0xe9, 0x2c, 0x14, 0x81, 0x57, 0x93,
                0x38, 0xda, 0x36, 0x2c, 0xb8, 0xd9, 0xf9, 0x25, 0xd7, 0xcb, 0xcc, 0xe0, 0xdf, 0xf7, 0x09, 0x87,
                0x69, 0xcf, 0x15, 0x95, 0x98, 0x67, 0xd5, 0x71, 0xc1, 0x71, 0x54, 0x50, 0xcb, 0x53, 0x01, 0x37,
            ]
        );

        let mut too_big_384 = [0_u8; 255 * 48 + 1];
        assert_eq!(
            hkdf_sha384(b"s", b"k", b"i", &mut too_big_384),
            Err(CryptoError::InvalidLength)
        );
        let mut too_big_512 = [0_u8; 255 * 64 + 1];
        assert_eq!(
            hkdf_sha512(b"s", b"k", b"i", &mut too_big_512),
            Err(CryptoError::InvalidLength)
        );
    }
}
