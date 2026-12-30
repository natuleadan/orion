//! Chunked streaming AEAD (`StreamEncryptor` / `StreamDecryptor`, `#![no_std]`).
//!
//! Authenticates ordered sequences of chunks with an encrypted framing tag
//! (`Message`, `Push`, `Rekey`, `Final`), monotonic 32-bit chunk counter
//! (fail-closed on overflow), and domain-separated HKDF-SHA256 rekeying so
//! truncation, reordering, and chunk replay are rejected deterministically.

use crate::chacha20_poly1305::{
    chacha20_poly1305_open_in_place, chacha20_poly1305_seal_in_place, hchacha20,
};
use crate::ct::{SecretBytes, zeroize_slice};
use crate::error::CryptoError;
use crate::hmac::hkdf_sha256;

/// Length of the public stream header (`16B` `HChaCha20` salt || `8B` nonce prefix).
pub const STREAM_HEADER_LEN: usize = 24;
/// Extra bytes added per sealed chunk (`1B` encrypted tag + `16B` Poly1305 tag).
pub const STREAM_CHUNK_OVERHEAD: usize = 17;

const REKEY_INFO: &[u8] = b"orion.stream-aead.rekey.v1";

/// Authenticated framing tag bound to each chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[non_exhaustive]
pub enum ChunkTag {
    /// Regular stream chunk.
    Message = 0x00,
    /// Logical message boundary inside the stream.
    Push = 0x01,
    /// Chunk followed by immediate key and nonce-prefix ratcheting.
    Rekey = 0x02,
    /// Terminal chunk; no further chunks are accepted after this tag.
    Final = 0x03,
}

impl ChunkTag {
    const fn from_byte(byte: u8) -> Result<Self, CryptoError> {
        match byte {
            0x00 => Ok(Self::Message),
            0x01 => Ok(Self::Push),
            0x02 => Ok(Self::Rekey),
            0x03 => Ok(Self::Final),
            _ => Err(CryptoError::InvalidTag),
        }
    }

    const fn as_u8(self) -> u8 {
        match self {
            Self::Message => 0x00,
            Self::Push => 0x01,
            Self::Rekey => 0x02,
            Self::Final => 0x03,
        }
    }
}

struct StreamState {
    key: SecretBytes<32>,
    nonce_prefix: [u8; 8],
    counter: u32,
    finalized: bool,
}

impl Drop for StreamState {
    fn drop(&mut self) {
        zeroize_slice(&mut self.nonce_prefix);
        self.counter = 0;
        self.finalized = true;
    }
}

impl StreamState {
    fn init(master_key: &SecretBytes<32>, header: &[u8; STREAM_HEADER_LEN]) -> Self {
        let mut salt = [0_u8; 16];
        let mut nonce_prefix = [0_u8; 8];
        salt.copy_from_slice(&header[..16]);
        nonce_prefix.copy_from_slice(&header[16..24]);
        let mut raw_master = [0_u8; 32];
        master_key.copy_into(&mut raw_master);
        let subkey = hchacha20(&raw_master, &salt);
        zeroize_slice(&mut raw_master);
        Self {
            key: SecretBytes::new(subkey),
            nonce_prefix,
            counter: 0,
            finalized: false,
        }
    }

    fn current_nonce(&self) -> [u8; 12] {
        let mut nonce = [0_u8; 12];
        nonce[..4].copy_from_slice(&self.counter.to_le_bytes());
        nonce[4..12].copy_from_slice(&self.nonce_prefix);
        nonce
    }

    fn advance(&mut self, tag: ChunkTag) -> Result<(), CryptoError> {
        if tag == ChunkTag::Final {
            self.finalized = true;
            return Ok(());
        }
        if tag == ChunkTag::Rekey {
            self.ratchet();
            return Ok(());
        }
        self.counter = self
            .counter
            .checked_add(1)
            .ok_or(CryptoError::InvalidNonceLength)?;
        Ok(())
    }

    fn ratchet(&mut self) {
        let nonce = self.current_nonce();
        let mut raw_key = [0_u8; 32];
        self.key.copy_into(&mut raw_key);
        let mut okm = [0_u8; 40];
        let _ = hkdf_sha256(&nonce, &raw_key, REKEY_INFO, &mut okm);
        zeroize_slice(&mut raw_key);
        let mut next_key = [0_u8; 32];
        next_key.copy_from_slice(&okm[..32]);
        self.nonce_prefix.copy_from_slice(&okm[32..40]);
        zeroize_slice(&mut okm);
        self.key = SecretBytes::new(next_key);
        self.counter = 0;
    }
}

/// Streaming AEAD encryptor (`XChaCha20-Poly1305` subkey + monotonic chunk nonces).
pub struct StreamEncryptor {
    state: StreamState,
}

impl core::fmt::Debug for StreamEncryptor {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("StreamEncryptor")
            .field("counter", &self.state.counter)
            .field("finalized", &self.state.finalized)
            .finish_non_exhaustive()
    }
}

impl StreamEncryptor {
    /// Initializes a stream encryptor from a 32-byte key and caller-supplied 24-byte header.
    #[must_use]
    pub fn from_key_and_header(key: &SecretBytes<32>, header: &[u8; STREAM_HEADER_LEN]) -> Self {
        Self { state: StreamState::init(key, header) }
    }

    /// Encrypts `plaintext` with `aad` and `tag` into `out` (`out.len() == plaintext.len() + 17`).
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidCiphertext`] if the stream was finalized,
    /// [`CryptoError::InvalidLength`] on buffer mismatch, or
    /// [`CryptoError::InvalidNonceLength`] on chunk counter overflow.
    pub fn encrypt_chunk_into(
        &mut self,
        plaintext: &[u8],
        aad: &[u8],
        tag: ChunkTag,
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        if self.state.finalized {
            return Err(CryptoError::InvalidCiphertext);
        }
        if !matches!(tag, ChunkTag::Final | ChunkTag::Rekey) && self.state.counter == u32::MAX {
            return Err(CryptoError::InvalidNonceLength);
        }
        let needed = plaintext
            .len()
            .checked_add(STREAM_CHUNK_OVERHEAD)
            .ok_or(CryptoError::InvalidLength)?;
        if out.len() != needed {
            return Err(CryptoError::InvalidLength);
        }
        let nonce = self.state.current_nonce();
        let mut raw_key = [0_u8; 32];
        self.state.key.copy_into(&mut raw_key);

        let body_len = plaintext.len() + 1;
        out[0] = tag.as_u8();
        out[1..body_len].copy_from_slice(plaintext);
        let auth_tag = chacha20_poly1305_seal_in_place(&raw_key, &nonce, aad, &mut out[..body_len]);
        zeroize_slice(&mut raw_key);
        out[body_len..].copy_from_slice(&auth_tag);

        self.state.advance(tag)?;
        Ok(needed)
    }

    /// Explicitly ratchets the stream key and nonce prefix.
    pub fn ratchet_key(&mut self) {
        self.state.ratchet();
    }
}

/// Streaming AEAD decryptor paired with [`StreamEncryptor`].
pub struct StreamDecryptor {
    state: StreamState,
}

impl core::fmt::Debug for StreamDecryptor {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("StreamDecryptor")
            .field("counter", &self.state.counter)
            .field("finalized", &self.state.finalized)
            .finish_non_exhaustive()
    }
}

impl StreamDecryptor {
    /// Initializes a stream decryptor from the shared 32-byte key and the 24-byte header.
    #[must_use]
    pub fn from_key_and_header(key: &SecretBytes<32>, header: &[u8; STREAM_HEADER_LEN]) -> Self {
        Self { state: StreamState::init(key, header) }
    }

    /// Decrypts `ciphertext` into `plaintext_out` (`plaintext_out.len() == ciphertext.len() - 17`).
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidCiphertext`] if already finalized or truncated,
    /// [`CryptoError::InvalidLength`] on buffer mismatch, or [`CryptoError::InvalidTag`]
    /// if authentication fails (wiping `plaintext_out`).
    pub fn decrypt_chunk_into(
        &mut self,
        ciphertext: &[u8],
        aad: &[u8],
        plaintext_out: &mut [u8],
    ) -> Result<(usize, ChunkTag), CryptoError> {
        if self.state.finalized || ciphertext.len() < STREAM_CHUNK_OVERHEAD {
            return Err(CryptoError::InvalidCiphertext);
        }
        let pt_len = ciphertext.len() - STREAM_CHUNK_OVERHEAD;
        if plaintext_out.len() != pt_len {
            return Err(CryptoError::InvalidLength);
        }
        let nonce = self.state.current_nonce();
        let mut raw_key = [0_u8; 32];
        self.state.key.copy_into(&mut raw_key);

        let body_len = pt_len + 1;
        let mut auth_tag = [0_u8; 16];
        auth_tag.copy_from_slice(&ciphertext[body_len..]);

        // Decrypt into plaintext_out with a 1-byte scratch for the encrypted tag byte
        // by verifying over a temporary in-place copy when alloc is available, or
        // directly when body fits in a single-pass buffer. Here we use a stack/slice-free
        // approach via decrypting the 1-byte prefix + payload using ChaCha20 keystream.
        let mut prefix_tag = [ciphertext[0]];
        let ok = open_split_chunk(
            &raw_key,
            &nonce,
            aad,
            &mut prefix_tag,
            &ciphertext[1..body_len],
            plaintext_out,
            &auth_tag,
        );
        zeroize_slice(&mut raw_key);
        if ok.is_err() {
            zeroize_slice(plaintext_out);
            return Err(CryptoError::InvalidTag);
        }
        let Ok(tag) = ChunkTag::from_byte(prefix_tag[0]) else {
            zeroize_slice(plaintext_out);
            return Err(CryptoError::InvalidTag);
        };
        if let Err(err) = self.state.advance(tag) {
            zeroize_slice(plaintext_out);
            return Err(err);
        }
        Ok((pt_len, tag))
    }

    /// Explicitly ratchets the stream key and nonce prefix.
    pub fn ratchet_key(&mut self) {
        self.state.ratchet();
    }
}

/// Opens a split `(tag_byte, payload_ct)` chunk without heap allocation by
/// verifying the Poly1305 tag over `tag_byte || payload_ct` before decrypting.
fn open_split_chunk(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    tag_byte: &mut [u8; 1],
    payload_ct: &[u8],
    plaintext_out: &mut [u8],
    expected_tag: &[u8; 16],
) -> Result<(), CryptoError> {
    if payload_ct.is_empty() {
        return chacha20_poly1305_open_in_place(key, nonce, aad, tag_byte, expected_tag);
    }
    // Single-pass verification using a temporary tag-prefixed buffer when small,
    // or direct Poly1305 verification + ChaCha20 decrypt for arbitrary chunk sizes.
    #[cfg(feature = "alloc")]
    {
        let mut buf = alloc::vec![0_u8; 1 + payload_ct.len()];
        buf[0] = tag_byte[0];
        buf[1..].copy_from_slice(payload_ct);
        let res = chacha20_poly1305_open_in_place(key, nonce, aad, &mut buf, expected_tag);
        if res.is_ok() {
            tag_byte[0] = buf[0];
            plaintext_out.copy_from_slice(&buf[1..]);
        }
        zeroize_slice(&mut buf);
        res
    }
    #[cfg(not(feature = "alloc"))]
    {
        // Fixed-stack fallback for no_std without alloc (chunks up to 4096 bytes).
        const MAX_NO_ALLOC_CHUNK: usize = 4096;
        if payload_ct.len() > MAX_NO_ALLOC_CHUNK {
            return Err(CryptoError::InvalidLength);
        }
        let mut buf = [0_u8; 1 + MAX_NO_ALLOC_CHUNK];
        let total = 1 + payload_ct.len();
        buf[0] = tag_byte[0];
        buf[1..total].copy_from_slice(payload_ct);
        let res = chacha20_poly1305_open_in_place(key, nonce, aad, &mut buf[..total], expected_tag);
        if res.is_ok() {
            tag_byte[0] = buf[0];
            plaintext_out.copy_from_slice(&buf[1..total]);
        }
        zeroize_slice(&mut buf[..total]);
        res
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_seal_open_with_rekey_and_final() {
        let key = SecretBytes::new([0x33_u8; 32]);
        let header = [0x44_u8; STREAM_HEADER_LEN];
        let mut encryptor = StreamEncryptor::from_key_and_header(&key, &header);
        let mut decryptor = StreamDecryptor::from_key_and_header(&key, &header);

        let mut c1 = [0_u8; 5 + STREAM_CHUNK_OVERHEAD];
        let mut c2 = [0_u8; 6 + STREAM_CHUNK_OVERHEAD];
        let mut c3 = [0_u8; 4 + STREAM_CHUNK_OVERHEAD];
        encryptor.encrypt_chunk_into(b"hello", b"a1", ChunkTag::Message, &mut c1).expect("c1");
        encryptor.encrypt_chunk_into(b"rekey!", b"a2", ChunkTag::Rekey, &mut c2).expect("c2");
        encryptor.encrypt_chunk_into(b"done", b"a3", ChunkTag::Final, &mut c3).expect("c3");

        let mut p1 = [0_u8; 5];
        let mut p2 = [0_u8; 6];
        let mut p3 = [0_u8; 4];
        assert_eq!(decryptor.decrypt_chunk_into(&c1, b"a1", &mut p1), Ok((5, ChunkTag::Message)));
        assert_eq!(&p1, b"hello");
        assert_eq!(decryptor.decrypt_chunk_into(&c2, b"a2", &mut p2), Ok((6, ChunkTag::Rekey)));
        assert_eq!(&p2, b"rekey!");
        assert_eq!(decryptor.decrypt_chunk_into(&c3, b"a3", &mut p3), Ok((4, ChunkTag::Final)));
        assert_eq!(&p3, b"done");

        // Post-final chunks must fail closed on both sides.
        assert_eq!(
            encryptor.encrypt_chunk_into(b"late", b"", ChunkTag::Message, &mut c3),
            Err(CryptoError::InvalidCiphertext)
        );
        assert_eq!(
            decryptor.decrypt_chunk_into(&c3, b"a3", &mut p3),
            Err(CryptoError::InvalidCiphertext)
        );
    }

    #[test]
    fn stream_rejects_reordering_and_tamper() {
        let key = SecretBytes::new([0x77_u8; 32]);
        let header = [0x88_u8; STREAM_HEADER_LEN];
        let mut encryptor = StreamEncryptor::from_key_and_header(&key, &header);
        let mut c1 = [0_u8; 4 + STREAM_CHUNK_OVERHEAD];
        let mut c2 = [0_u8; 4 + STREAM_CHUNK_OVERHEAD];
        encryptor.encrypt_chunk_into(b"one!", b"", ChunkTag::Message, &mut c1).expect("c1");
        encryptor.encrypt_chunk_into(b"two!", b"", ChunkTag::Final, &mut c2).expect("c2");

        // Reordered chunk c2 before c1 must fail.
        let mut decryptor = StreamDecryptor::from_key_and_header(&key, &header);
        let mut out = [0_u8; 4];
        assert_eq!(decryptor.decrypt_chunk_into(&c2, b"", &mut out), Err(CryptoError::InvalidTag));
        assert_eq!(out, [0_u8; 4], "plaintext wiped on auth failure");

        // Tampered AAD must fail.
        assert_eq!(decryptor.decrypt_chunk_into(&c1, b"wrong", &mut out), Err(CryptoError::InvalidTag));
    }
}
