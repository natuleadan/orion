//! RFC 9180 HPKE (Base Mode) over `DHKEM(X25519, HKDF-SHA256)` and hybrid PQ
//! `X-Wing (ML-KEM-768 + X25519)` with `HKDF-SHA256` and `ChaCha20-Poly1305` (`#![no_std]`).
//!
//! Zero external dependencies and zero `unsafe`. Every key schedule secret is
//! stored in [`SecretBytes`] and wiped on drop; sequence numbers fail closed on
//! overflow.

use orion_crypto::SecretBytes;
use orion_crypto::chacha20_poly1305::{
    chacha20_poly1305_open_in_place, chacha20_poly1305_seal_in_place,
};
use orion_crypto::hmac::{HmacSha256, hkdf_sha256_expand};

use crate::error::PqError;
use crate::traits::{EntropySource, PqKem};
use crate::x25519::{X25519_KEY_LEN, X25519PublicKey, X25519SecretKey};
use crate::xwing::MlKem768XWing;
use crate::zeroize::wipe_bytes;

/// Poly1305 authentication tag length for HPKE `ChaCha20Poly1305`.
pub const HPKE_TAG_LEN: usize = 16;

const HPKE_VERSION: &[u8] = b"HPKE-v1";
const MODE_BASE: u8 = 0x00;

/// `DHKEM(X25519, HKDF-SHA256)` KEM suite identifier (`b"KEM" || 0x0020`).
const KEM_SUITE_X25519: [u8; 5] = [b'K', b'E', b'M', 0x00, 0x20];
/// HPKE suite ID: `DHKEM(X25519, HKDF-SHA256)` + `HKDF-SHA256` + `ChaCha20Poly1305`.
const HPKE_SUITE_X25519: [u8; 10] = [b'H', b'P', b'K', b'E', 0x00, 0x20, 0x00, 0x01, 0x00, 0x03];
/// HPKE suite ID: `X-Wing (0x647a)` + `HKDF-SHA256` + `ChaCha20Poly1305`.
const HPKE_SUITE_XWING: [u8; 10] = [b'H', b'P', b'K', b'E', 0x64, 0x7a, 0x00, 0x01, 0x00, 0x03];

/// RFC 9180 HPKE Base Mode using `DHKEM(X25519, HKDF-SHA256)`, `HKDF-SHA256`, `ChaCha20Poly1305`.
#[derive(Debug, Clone, Copy)]
pub struct HpkeX25519;

/// RFC 9180 HPKE Base Mode using hybrid PQ `X-Wing`, `HKDF-SHA256`, `ChaCha20Poly1305`.
#[derive(Debug, Clone, Copy)]
pub struct HpkeXWing;

/// Stateful HPKE Base Mode encryption context (sender side).
pub struct HpkeSender {
    suite_id: [u8; 10],
    key: SecretBytes<32>,
    base_nonce: [u8; 12],
    exporter_secret: SecretBytes<32>,
    seq: u64,
}

impl core::fmt::Debug for HpkeSender {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("HpkeSender")
            .field("seq", &self.seq)
            .finish_non_exhaustive()
    }
}

impl Drop for HpkeSender {
    fn drop(&mut self) {
        wipe_bytes(&mut self.base_nonce);
        self.seq = 0;
    }
}

/// Stateful HPKE Base Mode decryption context (recipient side).
pub struct HpkeReceiver {
    suite_id: [u8; 10],
    key: SecretBytes<32>,
    base_nonce: [u8; 12],
    exporter_secret: SecretBytes<32>,
    seq: u64,
}

impl core::fmt::Debug for HpkeReceiver {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("HpkeReceiver")
            .field("seq", &self.seq)
            .finish_non_exhaustive()
    }
}

impl Drop for HpkeReceiver {
    fn drop(&mut self) {
        wipe_bytes(&mut self.base_nonce);
        self.seq = 0;
    }
}

impl HpkeSender {
    /// Encrypts `plaintext` in place with `aad`, appending the 16-byte tag into `tag_out`.
    ///
    /// # Errors
    ///
    /// Returns [`PqError::RandomnessExhausted`] if the sequence counter reaches `u64::MAX`.
    pub fn seal_in_place(
        &mut self,
        aad: &[u8],
        buffer: &mut [u8],
        tag_out: &mut [u8; HPKE_TAG_LEN],
    ) -> Result<(), PqError> {
        let nonce = compute_nonce(&self.base_nonce, self.seq);
        let next_seq = self
            .seq
            .checked_add(1)
            .ok_or(PqError::RandomnessExhausted)?;
        let mut raw_key = [0_u8; 32];
        self.key.copy_into(&mut raw_key);
        let tag = chacha20_poly1305_seal_in_place(&raw_key, &nonce, aad, buffer);
        wipe_bytes(&mut raw_key);
        *tag_out = tag;
        self.seq = next_seq;
        Ok(())
    }

    /// Exports an application secret of length `out.len()` bound to `exporter_context`.
    ///
    /// # Errors
    ///
    /// Returns [`PqError::InvalidLength`] if `out.len()` exceeds `255 * 32` or `u16::MAX`.
    pub fn export(&self, exporter_context: &[u8], out: &mut [u8]) -> Result<(), PqError> {
        export_secret(&self.suite_id, &self.exporter_secret, exporter_context, out)
    }
}

impl HpkeReceiver {
    /// Verifies `tag` and decrypts `buffer` in place with `aad`.
    ///
    /// # Errors
    ///
    /// Returns [`PqError::DecapsulationFailed`] on tag failure (wiping `buffer`),
    /// or [`PqError::RandomnessExhausted`] if the sequence counter reaches `u64::MAX`.
    pub fn open_in_place(
        &mut self,
        aad: &[u8],
        buffer: &mut [u8],
        tag: &[u8; HPKE_TAG_LEN],
    ) -> Result<(), PqError> {
        let nonce = compute_nonce(&self.base_nonce, self.seq);
        let next_seq = self
            .seq
            .checked_add(1)
            .ok_or(PqError::RandomnessExhausted)?;
        let mut raw_key = [0_u8; 32];
        self.key.copy_into(&mut raw_key);
        let verdict = chacha20_poly1305_open_in_place(&raw_key, &nonce, aad, buffer, tag);
        wipe_bytes(&mut raw_key);
        if verdict.is_err() {
            wipe_bytes(buffer);
            return Err(PqError::DecapsulationFailed);
        }
        self.seq = next_seq;
        Ok(())
    }

    /// Exports an application secret of length `out.len()` bound to `exporter_context`.
    ///
    /// # Errors
    ///
    /// Returns [`PqError::InvalidLength`] if `out.len()` exceeds `255 * 32` or `u16::MAX`.
    pub fn export(&self, exporter_context: &[u8], out: &mut [u8]) -> Result<(), PqError> {
        export_secret(&self.suite_id, &self.exporter_secret, exporter_context, out)
    }
}

impl HpkeX25519 {
    /// Derives a deterministic `DHKEM(X25519, HKDF-SHA256)` key pair from `ikm` (RFC 9180 §7.1.3).
    ///
    /// # Errors
    ///
    /// Returns [`PqError::InvalidLength`] if `ikm.len() < 32`.
    pub fn derive_key_pair(ikm: &[u8]) -> Result<(X25519SecretKey, X25519PublicKey), PqError> {
        if ikm.len() < X25519_KEY_LEN {
            return Err(PqError::InvalidLength);
        }
        let mut dkp_prk = labeled_extract(&KEM_SUITE_X25519, b"", b"dkp_prk", ikm);
        let mut sk_bytes = [0_u8; 32];
        labeled_expand(&KEM_SUITE_X25519, &dkp_prk, b"sk", b"", &mut sk_bytes)?;
        wipe_bytes(&mut dkp_prk);
        let secret = X25519SecretKey::from_bytes(sk_bytes);
        wipe_bytes(&mut sk_bytes);
        let public = secret.public_key();
        Ok((secret, public))
    }

    /// Sets up an HPKE Base sender context using an explicit ephemeral secret `sk_e`.
    ///
    /// # Errors
    ///
    /// Returns [`PqError::AllZeroSharedSecret`] if `recipient_pk` is a small-order point.
    pub fn setup_base_sender_with_ephemeral(
        recipient_pk: &X25519PublicKey,
        ephemeral_sk: &X25519SecretKey,
        info: &[u8],
    ) -> Result<([u8; X25519_KEY_LEN], HpkeSender), PqError> {
        let enc = *ephemeral_sk.public_key().as_bytes();
        let mut dh = ephemeral_sk.agree(recipient_pk)?;
        let mut shared = dhkem_extract_and_expand(&dh, &enc, recipient_pk.as_bytes())?;
        wipe_bytes(&mut dh);
        let (key, base_nonce, exporter_secret) = key_schedule_base(&HPKE_SUITE_X25519, &shared, info)?;
        wipe_bytes(&mut shared);
        Ok((
            enc,
            HpkeSender { suite_id: HPKE_SUITE_X25519, key, base_nonce, exporter_secret, seq: 0 },
        ))
    }

    /// Sets up an HPKE Base sender context using caller-supplied `entropy`.
    ///
    /// # Errors
    ///
    /// Returns [`PqError::RandomnessExhausted`] or [`PqError::AllZeroSharedSecret`].
    pub fn setup_base_sender(
        recipient_pk: &X25519PublicKey,
        entropy: &mut dyn EntropySource,
        info: &[u8],
    ) -> Result<([u8; X25519_KEY_LEN], HpkeSender), PqError> {
        let mut seed = [0_u8; 32];
        entropy.fill_bytes(&mut seed)?;
        let (ephemeral_sk, _) = Self::derive_key_pair(&seed)?;
        wipe_bytes(&mut seed);
        Self::setup_base_sender_with_ephemeral(recipient_pk, &ephemeral_sk, info)
    }

    /// Sets up an HPKE Base recipient context from `enc` and `recipient_sk`.
    ///
    /// # Errors
    ///
    /// Returns [`PqError::AllZeroSharedSecret`] if `enc` is a small-order point.
    pub fn setup_base_receiver(
        enc: &[u8; X25519_KEY_LEN],
        recipient_sk: &X25519SecretKey,
        info: &[u8],
    ) -> Result<HpkeReceiver, PqError> {
        let peer_pk = X25519PublicKey::from_bytes(*enc);
        let recipient_public = recipient_sk.public_key();
        let mut dh = recipient_sk.agree(&peer_pk)?;
        let mut shared = dhkem_extract_and_expand(&dh, enc, recipient_public.as_bytes())?;
        wipe_bytes(&mut dh);
        let (key, base_nonce, exporter_secret) = key_schedule_base(&HPKE_SUITE_X25519, &shared, info)?;
        wipe_bytes(&mut shared);
        Ok(HpkeReceiver { suite_id: HPKE_SUITE_X25519, key, base_nonce, exporter_secret, seq: 0 })
    }
}

impl HpkeXWing {
    /// Sets up a hybrid PQ `X-Wing` HPKE Base sender context.
    ///
    /// # Errors
    ///
    /// Returns [`PqError::InvalidLength`] or [`PqError::RandomnessExhausted`].
    pub fn setup_base_sender(
        recipient_encap_key: &[u8],
        entropy: &mut dyn EntropySource,
        info: &[u8],
        enc_out: &mut [u8],
    ) -> Result<HpkeSender, PqError> {
        let mut shared = [0_u8; 32];
        <MlKem768XWing as PqKem>::encapsulate(recipient_encap_key, entropy, enc_out, &mut shared)?;
        let (key, base_nonce, exporter_secret) = key_schedule_base(&HPKE_SUITE_XWING, &shared, info)?;
        wipe_bytes(&mut shared);
        Ok(HpkeSender { suite_id: HPKE_SUITE_XWING, key, base_nonce, exporter_secret, seq: 0 })
    }

    /// Sets up a hybrid PQ `X-Wing` HPKE Base recipient context.
    ///
    /// # Errors
    ///
    /// Returns [`PqError::InvalidLength`] or [`PqError::DecapsulationFailed`].
    pub fn setup_base_receiver(
        enc: &[u8],
        recipient_decap_key: &[u8],
        info: &[u8],
    ) -> Result<HpkeReceiver, PqError> {
        let mut shared = [0_u8; 32];
        <MlKem768XWing as PqKem>::decapsulate(recipient_decap_key, enc, &mut shared)?;
        let (key, base_nonce, exporter_secret) = key_schedule_base(&HPKE_SUITE_XWING, &shared, info)?;
        wipe_bytes(&mut shared);
        Ok(HpkeReceiver { suite_id: HPKE_SUITE_XWING, key, base_nonce, exporter_secret, seq: 0 })
    }
}

fn dhkem_extract_and_expand(
    dh: &[u8; 32],
    enc: &[u8; 32],
    pk_r: &[u8; 32],
) -> Result<[u8; 32], PqError> {
    let mut eae_prk = labeled_extract(&KEM_SUITE_X25519, b"", b"eae_prk", dh);
    let mut kem_ctx = [0_u8; 64];
    kem_ctx[..32].copy_from_slice(enc);
    kem_ctx[32..64].copy_from_slice(pk_r);
    let mut shared = [0_u8; 32];
    labeled_expand(&KEM_SUITE_X25519, &eae_prk, b"shared_secret", &kem_ctx, &mut shared)?;
    wipe_bytes(&mut eae_prk);
    Ok(shared)
}

fn key_schedule_base(
    suite_id: &[u8; 10],
    shared_secret: &[u8; 32],
    info: &[u8],
) -> Result<(SecretBytes<32>, [u8; 12], SecretBytes<32>), PqError> {
    let psk_id_hash = labeled_extract(suite_id, b"", b"psk_id_hash", b"");
    let info_hash = labeled_extract(suite_id, b"", b"info_hash", info);
    let mut ctx = [0_u8; 65];
    ctx[0] = MODE_BASE;
    ctx[1..33].copy_from_slice(&psk_id_hash);
    ctx[33..65].copy_from_slice(&info_hash);

    let mut secret = labeled_extract(suite_id, shared_secret, b"secret", b"");
    let mut raw_key = [0_u8; 32];
    let mut base_nonce = [0_u8; 12];
    let mut raw_exp = [0_u8; 32];
    labeled_expand(suite_id, &secret, b"key", &ctx, &mut raw_key)?;
    labeled_expand(suite_id, &secret, b"base_nonce", &ctx, &mut base_nonce)?;
    labeled_expand(suite_id, &secret, b"exp", &ctx, &mut raw_exp)?;
    wipe_bytes(&mut secret);
    Ok((SecretBytes::new(raw_key), base_nonce, SecretBytes::new(raw_exp)))
}

fn export_secret(
    suite_id: &[u8; 10],
    exporter_secret: &SecretBytes<32>,
    exporter_context: &[u8],
    out: &mut [u8],
) -> Result<(), PqError> {
    let mut raw_exp = [0_u8; 32];
    exporter_secret.copy_into(&mut raw_exp);
    let res = labeled_expand(suite_id, &raw_exp, b"sec", exporter_context, out);
    wipe_bytes(&mut raw_exp);
    res
}

fn labeled_extract(suite_id: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]) -> [u8; 32] {
    let effective_salt: &[u8] = if salt.is_empty() { &[0_u8; 32] } else { salt };
    let mut mac = HmacSha256::new(effective_salt);
    mac.update(HPKE_VERSION);
    mac.update(suite_id);
    mac.update(label);
    mac.update(ikm);
    mac.finalize()
}

fn labeled_expand(
    suite_id: &[u8],
    prk: &[u8; 32],
    label: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), PqError> {
    let out_len_u16 = u16::try_from(out.len()).map_err(|_err| PqError::InvalidLength)?;
    if out.len() > 255 * 32 {
        return Err(PqError::InvalidLength);
    }
    // Build labeled_info in a stack buffer for typical HPKE lengths, or chunked via HKDF-Expand.
    // RFC 9180 §4: labeled_info = I2OSP(L, 2) || "HPKE-v1" || suite_id || label || info.
    let prefix_len = 2 + HPKE_VERSION.len() + suite_id.len() + label.len();
    let total_info = prefix_len
        .checked_add(info.len())
        .ok_or(PqError::InvalidLength)?;
    if total_info <= 256 {
        let mut buf = [0_u8; 256];
        buf[0..2].copy_from_slice(&out_len_u16.to_be_bytes());
        let mut pos = 2;
        buf[pos..pos + HPKE_VERSION.len()].copy_from_slice(HPKE_VERSION);
        pos += HPKE_VERSION.len();
        buf[pos..pos + suite_id.len()].copy_from_slice(suite_id);
        pos += suite_id.len();
        buf[pos..pos + label.len()].copy_from_slice(label);
        pos += label.len();
        buf[pos..pos + info.len()].copy_from_slice(info);
        hkdf_sha256_expand(prk, &buf[..total_info], out).map_err(|_err| PqError::InvalidLength)
    } else {
        // Direct RFC 5869 HKDF-Expand loop supporting arbitrary-length info without heap.
        let mut prev = [0_u8; 32];
        let mut counter = 1_u8;
        let mut offset = 0_usize;
        while offset < out.len() {
            let mut mac = HmacSha256::new(prk);
            if offset > 0 {
                mac.update(&prev);
            }
            mac.update(&out_len_u16.to_be_bytes());
            mac.update(HPKE_VERSION);
            mac.update(suite_id);
            mac.update(label);
            mac.update(info);
            mac.update(&[counter]);
            prev = mac.finalize();
            let take = (out.len() - offset).min(32);
            out[offset..offset + take].copy_from_slice(&prev[..take]);
            offset += take;
            counter = counter.wrapping_add(1);
        }
        wipe_bytes(&mut prev);
        Ok(())
    }
}

fn compute_nonce(base_nonce: &[u8; 12], seq: u64) -> [u8; 12] {
    let mut nonce = *base_nonce;
    let seq_bytes = seq.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= seq_bytes[i];
    }
    nonce
}
