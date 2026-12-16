//! Legacy compatibility primitives restricted to RFC 6238 TOTP and RFC 6455.

use core::fmt;

const SHA1_IV: [u32; 5] = [
    0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476, 0xc3d2_e1f0,
];

/// Incremental SHA-1 hasher restricted to RFC 6238 TOTP and RFC 6455
/// `Sec-WebSocket-Accept` handshake derivation.
///
/// Do not use SHA-1 for general-purpose integrity or signatures.
///
/// # Examples
///
/// ```
/// use orion_crypto::rfc_compat::sha1;
///
/// let digest = sha1(b"abc");
/// assert_eq!(digest[0], 0xa9);
/// ```
#[derive(Clone, Copy)]
pub struct Sha1Hasher {
    state: [u32; 5],
    buffer: [u8; 64],
    buffer_len: usize,
    total_len: u64,
}

impl Sha1Hasher {
    /// Creates a new SHA-1 hasher.
    pub const fn new() -> Self {
        Self {
            state: SHA1_IV,
            buffer: [0_u8; 64],
            buffer_len: 0,
            total_len: 0,
        }
    }

    /// Feeds input bytes into the SHA-1 hasher.
    pub fn update(&mut self, mut data: &[u8]) {
        let added = u64::try_from(data.len()).unwrap_or(u64::MAX);
        self.total_len = self.total_len.wrapping_add(added);

        if self.buffer_len > 0 {
            let take = data.len().min(64 - self.buffer_len);
            self.buffer[self.buffer_len..self.buffer_len + take].copy_from_slice(&data[..take]);
            self.buffer_len += take;
            data = &data[take..];

            if self.buffer_len == 64 {
                let block = self.buffer;
                compress_sha1(&mut self.state, &block);
                self.buffer_len = 0;
            }
        }

        while data.len() >= 64 {
            let (chunk, rest) = data.split_at(64);
            let mut block = [0_u8; 64];
            block.copy_from_slice(chunk);
            compress_sha1(&mut self.state, &block);
            data = rest;
        }

        if !data.is_empty() {
            self.buffer[..data.len()].copy_from_slice(data);
            self.buffer_len = data.len();
        }
    }

    /// Finalizes the hash and returns the 20-byte SHA-1 digest.
    pub fn finalize(mut self) -> [u8; 20] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buffer[self.buffer_len] = 0x80;
        self.buffer_len += 1;

        if self.buffer_len > 56 {
            self.buffer[self.buffer_len..64].fill(0);
            let block = self.buffer;
            compress_sha1(&mut self.state, &block);
            self.buffer_len = 0;
        }

        self.buffer[self.buffer_len..56].fill(0);
        self.buffer[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buffer;
        compress_sha1(&mut self.state, &block);

        let mut out = [0_u8; 20];
        for (chunk, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(self.state.iter()) {
            chunk.copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

impl Default for Sha1Hasher {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for Sha1Hasher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sha1Hasher")
            .field("total_len", &self.total_len)
            .finish_non_exhaustive()
    }
}

/// Computes the SHA-1 digest of `data` for RFC 6238 / RFC 6455 compatibility.
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut hasher = Sha1Hasher::new();
    hasher.update(data);
    hasher.finalize()
}

#[expect(clippy::many_single_char_names, reason = "standard SHA-1 compression variables")]
fn compress_sha1(state: &mut [u32; 5], block: &[u8; 64]) {
    let mut w = [0_u32; 80];
    for (dst, chunk) in w[..16].iter_mut().zip(block.as_chunks::<4>().0) {
        *dst = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    for i in 16..80 {
        w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
    }

    let [mut a, mut b, mut c, mut d, mut e] = *state;

    for (i, &wi) in w.iter().enumerate() {
        let (f, k) = match i {
            0..=19 => ((b & c) | ((!b) & d), 0x5a82_7999_u32),
            20..=39 => (b ^ c ^ d, 0x6ed9_eba1_u32),
            40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc_u32),
            _ => (b ^ c ^ d, 0xca62_c1d6_u32),
        };
        let temp = a
            .rotate_left(5)
            .wrapping_add(f)
            .wrapping_add(e)
            .wrapping_add(k)
            .wrapping_add(wi);
        e = d;
        d = c;
        c = b.rotate_left(30);
        b = a;
        a = temp;
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
}
