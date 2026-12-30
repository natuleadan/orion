//! Sovereign pure-Rust `BLAKE2b` hash and keyed MAC (RFC 7693, `#![no_std]`).
//!
//! Supports unkeyed digests and keyed MACs of any output length `1..=64` bytes
//! with key lengths `0..=64` bytes. Internal state and block buffers are wiped
//! on drop with zero `unsafe`.

use crate::ct::{ct_eq, zeroize_slice};
use crate::error::CryptoError;

/// Maximum `BLAKE2b` digest length in bytes.
pub const BLAKE2B_MAX_OUT_LEN: usize = 64;
/// Maximum `BLAKE2b` key length in bytes.
pub const BLAKE2B_MAX_KEY_LEN: usize = 64;
/// `BLAKE2b` compression block size in bytes.
pub const BLAKE2B_BLOCK_LEN: usize = 128;

const IV: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];

const SIGMA: [[usize; 16]; 12] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

/// Incremental RFC 7693 `BLAKE2b` hasher and keyed MAC state.
pub struct Blake2bHasher {
    state: [u64; 8],
    buffer: [u8; BLAKE2B_BLOCK_LEN],
    buffer_len: usize,
    total_len: u128,
    out_len: usize,
}

impl core::fmt::Debug for Blake2bHasher {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("Blake2bHasher")
            .field("out_len", &self.out_len)
            .finish_non_exhaustive()
    }
}

impl Drop for Blake2bHasher {
    fn drop(&mut self) {
        self.state.fill(0);
        let _ = core::hint::black_box(&self.state);
        zeroize_slice(&mut self.buffer);
        self.buffer_len = 0;
        self.total_len = 0;
    }
}

impl Blake2bHasher {
    /// Creates an unkeyed `BLAKE2b` hasher with output length `1..=64` bytes.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidLength`] if `out_len` is `0` or exceeds `64`.
    pub fn new(out_len: usize) -> Result<Self, CryptoError> {
        Self::new_keyed(&[], out_len)
    }

    /// Creates a keyed `BLAKE2b` MAC hasher (`key.len() <= 64`, `out_len` in `1..=64`).
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidLength`] if `out_len` is outside `1..=64`,
    /// or [`CryptoError::InvalidKeyLength`] if `key.len() > 64`.
    pub fn new_keyed(key: &[u8], out_len: usize) -> Result<Self, CryptoError> {
        if out_len == 0 || out_len > BLAKE2B_MAX_OUT_LEN {
            return Err(CryptoError::InvalidLength);
        }
        if key.len() > BLAKE2B_MAX_KEY_LEN {
            return Err(CryptoError::InvalidKeyLength);
        }
        let mut state = IV;
        let out_u64 = u64::try_from(out_len).unwrap_or(0);
        let key_u64 = u64::try_from(key.len()).unwrap_or(0);
        state[0] ^= 0x0101_0000 ^ (key_u64 << 8) ^ out_u64;

        let mut hasher = Self {
            state,
            buffer: [0_u8; BLAKE2B_BLOCK_LEN],
            buffer_len: 0,
            total_len: 0,
            out_len,
        };
        if !key.is_empty() {
            hasher.buffer[..key.len()].copy_from_slice(key);
            hasher.buffer_len = BLAKE2B_BLOCK_LEN;
        }
        Ok(hasher)
    }

    /// Absorbs input bytes into the `BLAKE2b` state.
    pub fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            if self.buffer_len == BLAKE2B_BLOCK_LEN {
                self.total_len = self.total_len.wrapping_add(128);
                let block = self.buffer;
                compress(&mut self.state, &block, self.total_len, FinalFlag::Intermediate);
                self.buffer_len = 0;
            }
            let take = data.len().min(BLAKE2B_BLOCK_LEN - self.buffer_len);
            self.buffer[self.buffer_len..self.buffer_len + take].copy_from_slice(&data[..take]);
            self.buffer_len += take;
            data = &data[take..];
        }
    }

    /// Finalizes the digest into `out` (`out.len()` must equal `out_len`).
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidLength`] if `out.len() != self.out_len`.
    pub fn finalize_into(mut self, out: &mut [u8]) -> Result<(), CryptoError> {
        if out.len() != self.out_len {
            return Err(CryptoError::InvalidLength);
        }
        let added = u128::try_from(self.buffer_len).unwrap_or(0);
        self.total_len = self.total_len.wrapping_add(added);
        self.buffer[self.buffer_len..].fill(0);
        let block = self.buffer;
        compress(&mut self.state, &block, self.total_len, FinalFlag::Last);

        let mut raw = [0_u8; BLAKE2B_MAX_OUT_LEN];
        for (i, word) in self.state.iter().enumerate() {
            raw[i * 8..(i + 1) * 8].copy_from_slice(&word.to_le_bytes());
        }
        out.copy_from_slice(&raw[..self.out_len]);
        zeroize_slice(&mut raw);
        Ok(())
    }
}

/// Computes an unkeyed 64-byte `BLAKE2b`-512 digest.
#[must_use]
pub fn blake2b_512(data: &[u8]) -> [u8; 64] {
    let mut out = [0_u8; 64];
    if let Ok(mut hasher) = Blake2bHasher::new(64) {
        hasher.update(data);
        let _ = hasher.finalize_into(&mut out);
    }
    out
}

/// Computes a keyed `BLAKE2b` MAC into `out` (`key.len()` in `1..=64`, `out.len()` in `1..=64`).
///
/// # Errors
///
/// Returns [`CryptoError::InvalidKeyLength`] if `key` is empty or exceeds 64 bytes,
/// or [`CryptoError::InvalidLength`] if `out` is empty or exceeds 64 bytes.
pub fn blake2b_mac(key: &[u8], data: &[u8], out: &mut [u8]) -> Result<(), CryptoError> {
    if key.is_empty() || key.len() > BLAKE2B_MAX_KEY_LEN {
        return Err(CryptoError::InvalidKeyLength);
    }
    let mut hasher = Blake2bHasher::new_keyed(key, out.len())?;
    hasher.update(data);
    hasher.finalize_into(out)
}

/// Verifies a keyed `BLAKE2b` MAC in constant time.
///
/// # Errors
///
/// Returns [`CryptoError::InvalidKeyLength`], [`CryptoError::InvalidLength`],
/// or [`CryptoError::InvalidTag`] when verification fails.
pub fn verify_blake2b_mac(key: &[u8], data: &[u8], expected: &[u8]) -> Result<(), CryptoError> {
    if expected.is_empty() || expected.len() > BLAKE2B_MAX_OUT_LEN {
        return Err(CryptoError::InvalidLength);
    }
    let mut computed = [0_u8; BLAKE2B_MAX_OUT_LEN];
    let slice = &mut computed[..expected.len()];
    blake2b_mac(key, data, slice)?;
    let valid = ct_eq(slice, expected);
    zeroize_slice(&mut computed);
    if valid { Ok(()) } else { Err(CryptoError::InvalidTag) }
}

fn mix(work: &mut [u64; 16], idx: [usize; 4], x_word: u64, y_word: u64) {
    let [ia, ib, ic, id] = idx;
    work[ia] = work[ia].wrapping_add(work[ib]).wrapping_add(x_word);
    work[id] = (work[id] ^ work[ia]).rotate_right(32);
    work[ic] = work[ic].wrapping_add(work[id]);
    work[ib] = (work[ib] ^ work[ic]).rotate_right(24);
    work[ia] = work[ia].wrapping_add(work[ib]).wrapping_add(y_word);
    work[id] = (work[id] ^ work[ia]).rotate_right(16);
    work[ic] = work[ic].wrapping_add(work[id]);
    work[ib] = (work[ib] ^ work[ic]).rotate_right(63);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FinalFlag {
    Intermediate,
    Last,
}

fn compress(
    state: &mut [u64; 8],
    block: &[u8; BLAKE2B_BLOCK_LEN],
    counter: u128,
    final_flag: FinalFlag,
) {
    let mut words = [0_u64; 16];
    for (i, slot) in words.iter_mut().enumerate() {
        let mut buf = [0_u8; 8];
        buf.copy_from_slice(&block[i * 8..(i + 1) * 8]);
        *slot = u64::from_le_bytes(buf);
    }
    let mut work = [0_u64; 16];
    work[..8].copy_from_slice(state);
    work[8..16].copy_from_slice(&IV);
    let low_ctr = u64::try_from(counter & u128::from(u64::MAX)).unwrap_or(0);
    let high_ctr = u64::try_from(counter >> 64).unwrap_or(0);
    work[12] ^= low_ctr;
    work[13] ^= high_ctr;
    if final_flag == FinalFlag::Last {
        work[14] = !work[14];
    }

    for schedule in &SIGMA {
        mix(&mut work, [0, 4, 8, 12], words[schedule[0]], words[schedule[1]]);
        mix(&mut work, [1, 5, 9, 13], words[schedule[2]], words[schedule[3]]);
        mix(&mut work, [2, 6, 10, 14], words[schedule[4]], words[schedule[5]]);
        mix(&mut work, [3, 7, 11, 15], words[schedule[6]], words[schedule[7]]);
        mix(&mut work, [0, 5, 10, 15], words[schedule[8]], words[schedule[9]]);
        mix(&mut work, [1, 6, 11, 12], words[schedule[10]], words[schedule[11]]);
        mix(&mut work, [2, 7, 8, 13], words[schedule[12]], words[schedule[13]]);
        mix(&mut work, [3, 4, 9, 14], words[schedule[14]], words[schedule[15]]);
    }

    for i in 0..8 {
        state[i] ^= work[i] ^ work[i + 8];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc7693_appendix_a_abc_vector() {
        let digest = blake2b_512(b"abc");
        let mut hex = [0_u8; 128];
        crate::hex::ct_hex_encode_into(&digest, &mut hex).expect("hex");
        assert_eq!(
            core::str::from_utf8(&hex).expect("utf8"),
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1\
             7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
        );
    }

    #[test]
    fn blake2b_empty_and_streaming_match() {
        let empty = blake2b_512(b"");
        let mut hex = [0_u8; 128];
        crate::hex::ct_hex_encode_into(&empty, &mut hex).expect("hex");
        assert_eq!(
            core::str::from_utf8(&hex).expect("utf8"),
            "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419\
             d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce"
        );

        let payload = [0x5a_u8; 300];
        let one_shot = blake2b_512(&payload);
        let mut streamed = [0_u8; 64];
        let mut hasher = Blake2bHasher::new(64).expect("hasher");
        hasher.update(&payload[..17]);
        hasher.update(&payload[17..145]);
        hasher.update(&payload[145..]);
        hasher.finalize_into(&mut streamed).expect("finalize");
        assert_eq!(one_shot, streamed);
    }

    #[test]
    fn keyed_mac_roundtrips_and_rejects_tamper() {
        let mut tag = [0_u8; 32];
        blake2b_mac(b"secret-key", b"message", &mut tag).expect("mac");
        assert_eq!(verify_blake2b_mac(b"secret-key", b"message", &tag), Ok(()));
        assert_eq!(
            verify_blake2b_mac(b"wrong-key!", b"message", &tag),
            Err(CryptoError::InvalidTag)
        );
        tag[0] ^= 1;
        assert_eq!(
            verify_blake2b_mac(b"secret-key", b"message", &tag),
            Err(CryptoError::InvalidTag)
        );
        assert_eq!(blake2b_mac(&[], b"m", &mut tag), Err(CryptoError::InvalidKeyLength));
    }
}
