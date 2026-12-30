//! Sovereign PBKDF2-HMAC-SHA256 and PBKDF2-HMAC-SHA512 (RFC 8018 §5.2, `#![no_std]`).
//!
//! Zero external dependencies and zero `unsafe`. Rejects `iterations == 0`
//! and empty output buffers fail-closed, wiping intermediate PRF blocks.

use crate::ct::zeroize_slice;
use crate::error::CryptoError;
use crate::hmac::{HmacSha256, HmacSha512};

/// Derives key material using PBKDF2-HMAC-SHA256 into `out`.
///
/// # Errors
///
/// Returns [`CryptoError::InvalidLength`] if `iterations == 0` or `out.is_empty()`.
pub fn pbkdf2_hmac_sha256(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    out: &mut [u8],
) -> Result<(), CryptoError> {
    if iterations == 0 || out.is_empty() {
        return Err(CryptoError::InvalidLength);
    }
    let mut block_index = 1_u32;
    for chunk in out.chunks_mut(32) {
        let mut prf = HmacSha256::new(password);
        prf.update(salt);
        prf.update(&block_index.to_be_bytes());
        let mut current = prf.finalize();
        let mut acc = current;

        for _ in 1..iterations {
            let mut next_prf = HmacSha256::new(password);
            next_prf.update(&current);
            current = next_prf.finalize();
            for (slot, byte) in acc.iter_mut().zip(current.iter()) {
                *slot ^= *byte;
            }
        }
        chunk.copy_from_slice(&acc[..chunk.len()]);
        zeroize_slice(&mut current);
        zeroize_slice(&mut acc);
        block_index = block_index
            .checked_add(1)
            .ok_or(CryptoError::InvalidLength)?;
    }
    Ok(())
}

/// Derives key material using PBKDF2-HMAC-SHA512 into `out`.
///
/// # Errors
///
/// Returns [`CryptoError::InvalidLength`] if `iterations == 0` or `out.is_empty()`.
pub fn pbkdf2_hmac_sha512(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    out: &mut [u8],
) -> Result<(), CryptoError> {
    if iterations == 0 || out.is_empty() {
        return Err(CryptoError::InvalidLength);
    }
    let mut block_index = 1_u32;
    for chunk in out.chunks_mut(64) {
        let mut prf = HmacSha512::new(password);
        prf.update(salt);
        prf.update(&block_index.to_be_bytes());
        let mut current = prf.finalize();
        let mut acc = current;

        for _ in 1..iterations {
            let mut next_prf = HmacSha512::new(password);
            next_prf.update(&current);
            current = next_prf.finalize();
            for (slot, byte) in acc.iter_mut().zip(current.iter()) {
                *slot ^= *byte;
            }
        }
        chunk.copy_from_slice(&acc[..chunk.len()]);
        zeroize_slice(&mut current);
        zeroize_slice(&mut acc);
        block_index = block_index
            .checked_add(1)
            .ok_or(CryptoError::InvalidLength)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_pbkdf2_hmac_sha256_vectors() {
        let mut dk = [0_u8; 32];
        pbkdf2_hmac_sha256(b"password", b"salt", 1, &mut dk).expect("c=1");
        let mut hex = [0_u8; 64];
        crate::hex::ct_hex_encode_into(&dk, &mut hex).expect("hex");
        assert_eq!(
            core::str::from_utf8(&hex).expect("utf8"),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );

        pbkdf2_hmac_sha256(b"password", b"salt", 2, &mut dk).expect("c=2");
        crate::hex::ct_hex_encode_into(&dk, &mut hex).expect("hex");
        assert_eq!(
            core::str::from_utf8(&hex).expect("utf8"),
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
        );
    }

    #[test]
    fn rfc_pbkdf2_hmac_sha512_vector_and_rejections() {
        let mut dk = [0_u8; 64];
        pbkdf2_hmac_sha512(b"password", b"salt", 1, &mut dk).expect("c=1");
        let mut hex = [0_u8; 128];
        crate::hex::ct_hex_encode_into(&dk, &mut hex).expect("hex");
        assert_eq!(
            core::str::from_utf8(&hex).expect("utf8"),
            "867f70cf1ade02cff3752599a3a53dc4af34c7a669815ae5d513554e1c8cf252\
             c02d470a285a0501bad999bfe943c08f050235d7d68b1da55e63f73b60a57fce"
        );

        assert_eq!(
            pbkdf2_hmac_sha256(b"password", b"salt", 0, &mut dk),
            Err(CryptoError::InvalidLength)
        );
        assert_eq!(
            pbkdf2_hmac_sha512(b"password", b"salt", 1, &mut []),
            Err(CryptoError::InvalidLength)
        );
    }
}
