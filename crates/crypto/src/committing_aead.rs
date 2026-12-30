//! Key-committing AEAD (`CommittingXChaCha20Poly1305`, `#![no_std]`).
//!
//! Standard `XChaCha20-Poly1305` is not key-committing: an adversary can craft
//! a ciphertext that decrypts validly under two distinct keys. This module
//! derives independent `(encryption_key, commitment_key)` subkeys via
//! `HKDF-SHA256` bound to the 24-byte nonce and attaches a 32-byte
//! `HMAC-SHA256` commitment tag over `(nonce, aad, ciphertext, poly1305_tag)`
//! verified in constant time before decryption.

use crate::chacha20_poly1305::{
    xchacha20_poly1305_open_in_place, xchacha20_poly1305_seal_in_place,
};
use crate::ct::{SecretBytes, ct_eq, zeroize_slice};
use crate::error::CryptoError;
use crate::hmac::{HmacSha256, hkdf_sha256};

/// Nonce length in bytes for `CommittingXChaCha20Poly1305`.
pub const COMMITTING_NONCE_LEN: usize = 24;
/// Authentication + key-commitment overhead (`16B` Poly1305 + `32B` HMAC-SHA256).
pub const COMMITTING_OVERHEAD: usize = 48;

const SUBKEY_INFO: &[u8] = b"orion.committing-xchacha20poly1305.v1";
const COMMIT_DOMAIN: &[u8] = b"orion.commit-tag.v1\0";

/// Key-committing `XChaCha20-Poly1305` cipher (`#![no_std]`, zero `unsafe`).
#[derive(Debug, Clone, Copy)]
pub struct CommittingXChaCha20Poly1305;

fn derive_subkeys(master_key: &SecretBytes<32>, nonce: &[u8; 24]) -> ([u8; 32], [u8; 32]) {
    let mut raw_master = [0_u8; 32];
    master_key.copy_into(&mut raw_master);
    let mut okm = [0_u8; 64];
    let _ = hkdf_sha256(nonce, &raw_master, SUBKEY_INFO, &mut okm);
    zeroize_slice(&mut raw_master);
    let mut enc_key = [0_u8; 32];
    let mut commit_key = [0_u8; 32];
    enc_key.copy_from_slice(&okm[..32]);
    commit_key.copy_from_slice(&okm[32..64]);
    zeroize_slice(&mut okm);
    (enc_key, commit_key)
}

fn compute_commitment(
    commit_key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    ciphertext: &[u8],
    poly_tag: &[u8; 16],
) -> [u8; 32] {
    let mut mac = HmacSha256::new(commit_key);
    mac.update(COMMIT_DOMAIN);
    mac.update(nonce);
    let aad_len = u64::try_from(aad.len()).unwrap_or(u64::MAX);
    let ct_len = u64::try_from(ciphertext.len()).unwrap_or(u64::MAX);
    mac.update(&aad_len.to_be_bytes());
    mac.update(aad);
    mac.update(&ct_len.to_be_bytes());
    mac.update(ciphertext);
    mac.update(poly_tag);
    mac.finalize()
}

impl CommittingXChaCha20Poly1305 {
    /// Seals `plaintext` into `out` (`out.len() == plaintext.len() + 48`).
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidLength`] if `out.len() != plaintext.len() + 48`.
    pub fn seal_into(
        key: &SecretBytes<32>,
        nonce: &[u8; COMMITTING_NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        let needed = plaintext
            .len()
            .checked_add(COMMITTING_OVERHEAD)
            .ok_or(CryptoError::InvalidLength)?;
        if out.len() != needed {
            return Err(CryptoError::InvalidLength);
        }
        let (mut enc_key, mut commit_key) = derive_subkeys(key, nonce);
        let ct_len = plaintext.len();
        out[..ct_len].copy_from_slice(plaintext);
        let poly_tag = xchacha20_poly1305_seal_in_place(&enc_key, nonce, aad, &mut out[..ct_len]);
        let commit_tag = compute_commitment(&commit_key, nonce, aad, &out[..ct_len], &poly_tag);
        zeroize_slice(&mut enc_key);
        zeroize_slice(&mut commit_key);

        out[ct_len..ct_len + 16].copy_from_slice(&poly_tag);
        out[ct_len + 16..needed].copy_from_slice(&commit_tag);
        Ok(needed)
    }

    /// Verifies commitment and Poly1305 tags, then decrypts `ciphertext` into `plaintext_out`.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidCiphertext`] if `ciphertext` is shorter than 48 bytes,
    /// [`CryptoError::InvalidLength`] if `plaintext_out.len() != ciphertext.len() - 48`,
    /// or [`CryptoError::InvalidTag`] if either tag fails (wiping `plaintext_out`).
    pub fn open_into(
        key: &SecretBytes<32>,
        nonce: &[u8; COMMITTING_NONCE_LEN],
        aad: &[u8],
        ciphertext: &[u8],
        plaintext_out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        if ciphertext.len() < COMMITTING_OVERHEAD {
            return Err(CryptoError::InvalidCiphertext);
        }
        let pt_len = ciphertext.len() - COMMITTING_OVERHEAD;
        if plaintext_out.len() != pt_len {
            return Err(CryptoError::InvalidLength);
        }
        let ct_body = &ciphertext[..pt_len];
        let mut poly_tag = [0_u8; 16];
        let mut commit_tag = [0_u8; 32];
        poly_tag.copy_from_slice(&ciphertext[pt_len..pt_len + 16]);
        commit_tag.copy_from_slice(&ciphertext[pt_len + 16..]);

        let (mut enc_key, mut commit_key) = derive_subkeys(key, nonce);
        let expected_commit = compute_commitment(&commit_key, nonce, aad, ct_body, &poly_tag);
        zeroize_slice(&mut commit_key);

        if !ct_eq(&expected_commit, &commit_tag) {
            zeroize_slice(&mut enc_key);
            zeroize_slice(plaintext_out);
            return Err(CryptoError::InvalidTag);
        }
        plaintext_out.copy_from_slice(ct_body);
        let verdict = xchacha20_poly1305_open_in_place(&enc_key, nonce, aad, plaintext_out, &poly_tag);
        zeroize_slice(&mut enc_key);
        if verdict.is_err() {
            zeroize_slice(plaintext_out);
            return Err(CryptoError::InvalidTag);
        }
        Ok(pt_len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn committing_aead_roundtrips_and_binds_key_and_tags() {
        let key_a = SecretBytes::new([0x11_u8; 32]);
        let key_b = SecretBytes::new([0x22_u8; 32]);
        let nonce = [0x99_u8; 24];
        let mut sealed = [0_u8; 12 + COMMITTING_OVERHEAD];
        CommittingXChaCha20Poly1305::seal_into(&key_a, &nonce, b"aad", b"hello-commit", &mut sealed)
            .expect("seal");

        let mut plain = [0_u8; 12];
        assert_eq!(
            CommittingXChaCha20Poly1305::open_into(&key_a, &nonce, b"aad", &sealed, &mut plain),
            Ok(12)
        );
        assert_eq!(&plain, b"hello-commit");

        // Wrong key rejected before decryption.
        assert_eq!(
            CommittingXChaCha20Poly1305::open_into(&key_b, &nonce, b"aad", &sealed, &mut plain),
            Err(CryptoError::InvalidTag)
        );
        assert_eq!(plain, [0_u8; 12]);

        // Commitment tag flip rejected.
        let mut flipped = sealed;
        let last = flipped.len() - 1;
        flipped[last] ^= 0x01;
        assert_eq!(
            CommittingXChaCha20Poly1305::open_into(&key_a, &nonce, b"aad", &flipped, &mut plain),
            Err(CryptoError::InvalidTag)
        );
    }
}
