//! Constant-time `ChaCha20`, `HChaCha20`, `Poly1305`, and AEAD constructions (RFC 8439).

use crate::ct::{ct_eq, zeroize_slice};
use crate::error::CryptoError;

const CHACHA_CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] = (state[d] ^ state[a]).rotate_left(16);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_left(12);

    state[a] = state[a].wrapping_add(state[b]);
    state[d] = (state[d] ^ state[a]).rotate_left(8);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_left(7);
}

fn chacha_rounds(state: &mut [u32; 16]) {
    for _ in 0..10 {
        quarter_round(state, 0, 4, 8, 12);
        quarter_round(state, 1, 5, 9, 13);
        quarter_round(state, 2, 6, 10, 14);
        quarter_round(state, 3, 7, 11, 15);

        quarter_round(state, 0, 5, 10, 15);
        quarter_round(state, 1, 6, 11, 12);
        quarter_round(state, 2, 7, 8, 13);
        quarter_round(state, 3, 4, 9, 14);
    }
}

fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut initial = [0_u32; 16];
    initial[..4].copy_from_slice(&CHACHA_CONSTANTS);
    for (dst, chunk) in initial[4..12].iter_mut().zip(key.as_chunks::<4>().0) {
        *dst = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    initial[12] = counter;
    for (dst, chunk) in initial[13..16].iter_mut().zip(nonce.as_chunks::<4>().0) {
        *dst = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }

    let mut working = initial;
    chacha_rounds(&mut working);

    let mut out = [0_u8; 64];
    for (i, chunk) in out.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        let word = working[i].wrapping_add(initial[i]);
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    initial.fill(0);
    working.fill(0);
    out
}

/// Derives a 256-bit subkey via `HChaCha20` from `key` and a 16-byte `nonce`.
pub fn hchacha20(key: &[u8; 32], nonce: &[u8; 16]) -> [u8; 32] {
    let mut state = [0_u32; 16];
    state[..4].copy_from_slice(&CHACHA_CONSTANTS);
    for (dst, chunk) in state[4..12].iter_mut().zip(key.as_chunks::<4>().0) {
        *dst = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    for (dst, chunk) in state[12..16].iter_mut().zip(nonce.as_chunks::<4>().0) {
        *dst = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }

    chacha_rounds(&mut state);

    let mut subkey = [0_u8; 32];
    for (chunk, word) in subkey[..16].as_chunks_mut::<4>().0.iter_mut().zip(state[0..4].iter()) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    for (chunk, word) in subkey[16..32].as_chunks_mut::<4>().0.iter_mut().zip(state[12..16].iter()) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    state.fill(0);
    subkey
}

fn chacha20_xor_in_place(key: &[u8; 32], initial_counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
    let mut counter = initial_counter;
    for chunk in data.chunks_mut(64) {
        let mut block = chacha20_block(key, counter, nonce);
        for (dst, src) in chunk.iter_mut().zip(block.iter()) {
            *dst ^= *src;
        }
        zeroize_slice(&mut block);
        counter = counter.wrapping_add(1);
    }
}

struct Poly1305 {
    r: [u64; 5],
    s: [u64; 4],
    h: [u64; 5],
}

impl Poly1305 {
    fn new(key: &[u8; 32]) -> Self {
        let t0 = u32::from_le_bytes([key[0], key[1], key[2], key[3]]) & 0x0fff_ffff;
        let t1 = u32::from_le_bytes([key[4], key[5], key[6], key[7]]) & 0x0fff_fffc;
        let t2 = u32::from_le_bytes([key[8], key[9], key[10], key[11]]) & 0x0fff_fffc;
        let t3 = u32::from_le_bytes([key[12], key[13], key[14], key[15]]) & 0x0fff_fffc;

        let r0 = u64::from(t0 & 0x03ff_ffff);
        let r1 = u64::from(((t0 >> 26) | (t1 << 6)) & 0x03ff_ffff);
        let r2 = u64::from(((t1 >> 20) | (t2 << 12)) & 0x03ff_ffff);
        let r3 = u64::from(((t2 >> 14) | (t3 << 18)) & 0x03ff_ffff);
        let r4 = u64::from((t3 >> 8) & 0x03ff_ffff);

        let s = [
            u64::from(u32::from_le_bytes([key[16], key[17], key[18], key[19]])),
            u64::from(u32::from_le_bytes([key[20], key[21], key[22], key[23]])),
            u64::from(u32::from_le_bytes([key[24], key[25], key[26], key[27]])),
            u64::from(u32::from_le_bytes([key[28], key[29], key[30], key[31]])),
        ];

        Self {
            r: [r0, r1, r2, r3, r4],
            s,
            h: [0; 5],
        }
    }

    fn update_padded(&mut self, data: &[u8]) {
        for chunk in data.chunks(16) {
            if chunk.len() == 16 {
                let mut block = [0_u8; 16];
                block.copy_from_slice(chunk);
                self.process_block(&block, 1 << 24);
            } else {
                let mut block = [0_u8; 16];
                block[..chunk.len()].copy_from_slice(chunk);
                // Zero-pad remainder to 16 bytes for AEAD MAC framing (RFC 8439 Section 2.8).
                self.process_block(&block, 1 << 24);
            }
        }
    }

    fn process_block(&mut self, block: &[u8; 16], hibit: u64) {
        let t0 = u32::from_le_bytes([block[0], block[1], block[2], block[3]]);
        let t1 = u32::from_le_bytes([block[4], block[5], block[6], block[7]]);
        let t2 = u32::from_le_bytes([block[8], block[9], block[10], block[11]]);
        let t3 = u32::from_le_bytes([block[12], block[13], block[14], block[15]]);

        self.h[0] += u64::from(t0 & 0x03ff_ffff);
        self.h[1] += u64::from(((t0 >> 26) | (t1 << 6)) & 0x03ff_ffff);
        self.h[2] += u64::from(((t1 >> 20) | (t2 << 12)) & 0x03ff_ffff);
        self.h[3] += u64::from(((t2 >> 14) | (t3 << 18)) & 0x03ff_ffff);
        self.h[4] += u64::from(t3 >> 8) | hibit;

        let [r0, r1, r2, r3, r4] = self.r;
        let s1 = r1 * 5;
        let s2 = r2 * 5;
        let s3 = r3 * 5;
        let s4 = r4 * 5;

        let d0 = self.h[0] * r0 + self.h[1] * s4 + self.h[2] * s3 + self.h[3] * s2 + self.h[4] * s1;
        let mut d1 =
            self.h[0] * r1 + self.h[1] * r0 + self.h[2] * s4 + self.h[3] * s3 + self.h[4] * s2;
        let mut d2 =
            self.h[0] * r2 + self.h[1] * r1 + self.h[2] * r0 + self.h[3] * s4 + self.h[4] * s3;
        let mut d3 =
            self.h[0] * r3 + self.h[1] * r2 + self.h[2] * r1 + self.h[3] * r0 + self.h[4] * s4;
        let mut d4 =
            self.h[0] * r4 + self.h[1] * r3 + self.h[2] * r2 + self.h[3] * r1 + self.h[4] * r0;

        let mut c = d0 >> 26;
        self.h[0] = d0 & 0x03ff_ffff;
        d1 += c;
        c = d1 >> 26;
        self.h[1] = d1 & 0x03ff_ffff;
        d2 += c;
        c = d2 >> 26;
        self.h[2] = d2 & 0x03ff_ffff;
        d3 += c;
        c = d3 >> 26;
        self.h[3] = d3 & 0x03ff_ffff;
        d4 += c;
        c = d4 >> 26;
        self.h[4] = d4 & 0x03ff_ffff;
        self.h[0] += c * 5;
        c = self.h[0] >> 26;
        self.h[0] &= 0x03ff_ffff;
        self.h[1] += c;
    }

    fn finalize(mut self) -> [u8; 16] {
        let mut c = self.h[1] >> 26;
        self.h[1] &= 0x03ff_ffff;
        self.h[2] += c;
        c = self.h[2] >> 26;
        self.h[2] &= 0x03ff_ffff;
        self.h[3] += c;
        c = self.h[3] >> 26;
        self.h[3] &= 0x03ff_ffff;
        self.h[4] += c;
        c = self.h[4] >> 26;
        self.h[4] &= 0x03ff_ffff;
        self.h[0] += c * 5;
        c = self.h[0] >> 26;
        self.h[0] &= 0x03ff_ffff;
        self.h[1] += c;

        // Compute h + 5 - 2^130 in constant time to reduce modulo 2^130 - 5.
        let mut g0 = self.h[0] + 5;
        c = g0 >> 26;
        g0 &= 0x03ff_ffff;
        let mut g1 = self.h[1] + c;
        c = g1 >> 26;
        g1 &= 0x03ff_ffff;
        let mut g2 = self.h[2] + c;
        c = g2 >> 26;
        g2 &= 0x03ff_ffff;
        let mut g3 = self.h[3] + c;
        c = g3 >> 26;
        g3 &= 0x03ff_ffff;
        let g4 = (self.h[4] + c).wrapping_sub(1 << 26);

        // If bit 63 of g4 is 1, h < p so mask is 0; otherwise h >= p so mask is all-ones.
        let mask = (g4 >> 63).wrapping_sub(1);
        let nmask = !mask;
        let h0 = (self.h[0] & nmask) | (g0 & mask);
        let h1 = (self.h[1] & nmask) | (g1 & mask);
        let h2 = (self.h[2] & nmask) | (g2 & mask);
        let h3 = (self.h[3] & nmask) | (g3 & mask);
        let h4 = (self.h[4] & nmask) | (g4 & mask);

        let f0 = ((h0 | (h1 << 26)) & 0xffff_ffff) + self.s[0];
        let f1 = (((h1 >> 6) | (h2 << 20)) & 0xffff_ffff) + self.s[1] + (f0 >> 32);
        let f2 = (((h2 >> 12) | (h3 << 14)) & 0xffff_ffff) + self.s[2] + (f1 >> 32);
        let f3 = (((h3 >> 18) | (h4 << 8)) & 0xffff_ffff) + self.s[3] + (f2 >> 32);

        let w0 = u32::try_from(f0 & 0xffff_ffff).unwrap_or(0);
        let w1 = u32::try_from(f1 & 0xffff_ffff).unwrap_or(0);
        let w2 = u32::try_from(f2 & 0xffff_ffff).unwrap_or(0);
        let w3 = u32::try_from(f3 & 0xffff_ffff).unwrap_or(0);

        let mut tag = [0_u8; 16];
        tag[0..4].copy_from_slice(&w0.to_le_bytes());
        tag[4..8].copy_from_slice(&w1.to_le_bytes());
        tag[8..12].copy_from_slice(&w2.to_le_bytes());
        tag[12..16].copy_from_slice(&w3.to_le_bytes());
        self.r.fill(0);
        self.s.fill(0);
        self.h.fill(0);
        tag
    }
}

fn compute_aead_tag(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let mut otk_block = chacha20_block(key, 0, nonce);
    let mut otk = [0_u8; 32];
    otk.copy_from_slice(&otk_block[..32]);
    zeroize_slice(&mut otk_block);

    let mut poly = Poly1305::new(&otk);
    zeroize_slice(&mut otk);

    poly.update_padded(aad);
    poly.update_padded(ciphertext);

    let mut len_block = [0_u8; 16];
    let aad_len = u64::try_from(aad.len()).unwrap_or(u64::MAX);
    let ct_len = u64::try_from(ciphertext.len()).unwrap_or(u64::MAX);
    len_block[..8].copy_from_slice(&aad_len.to_le_bytes());
    len_block[8..16].copy_from_slice(&ct_len.to_le_bytes());
    poly.process_block(&len_block, 1 << 24);
    poly.finalize()
}

/// Encrypts `buffer` in place using `ChaCha20-Poly1305` (RFC 8439) and returns
/// the 16-byte authentication tag.
pub fn chacha20_poly1305_seal_in_place(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    buffer: &mut [u8],
) -> [u8; 16] {
    chacha20_xor_in_place(key, 1, nonce, buffer);
    compute_aead_tag(key, nonce, aad, buffer)
}

/// Decrypts `buffer` in place using `ChaCha20-Poly1305` (RFC 8439).
///
/// On tag mismatch, `buffer` is immediately zeroized before returning
/// [`CryptoError::InvalidTag`].
///
/// # Errors
///
/// Returns [`CryptoError::InvalidTag`] if `tag` does not match.
pub fn chacha20_poly1305_open_in_place(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    buffer: &mut [u8],
    tag: &[u8; 16],
) -> Result<(), CryptoError> {
    let expected = compute_aead_tag(key, nonce, aad, buffer);
    if !ct_eq(&expected, tag) {
        zeroize_slice(buffer);
        return Err(CryptoError::InvalidTag);
    }
    chacha20_xor_in_place(key, 1, nonce, buffer);
    Ok(())
}

/// Encrypts `buffer` in place using `XChaCha20-Poly1305` (24-byte nonce) and
/// returns the 16-byte authentication tag.
pub fn xchacha20_poly1305_seal_in_place(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    buffer: &mut [u8],
) -> [u8; 16] {
    let mut h_nonce = [0_u8; 16];
    h_nonce.copy_from_slice(&nonce[..16]);
    let mut subkey = hchacha20(key, &h_nonce);
    let mut subnonce = [0_u8; 12];
    subnonce[4..12].copy_from_slice(&nonce[16..24]);
    let tag = chacha20_poly1305_seal_in_place(&subkey, &subnonce, aad, buffer);
    zeroize_slice(&mut subkey);
    tag
}

/// Decrypts `buffer` in place using `XChaCha20-Poly1305` (24-byte nonce).
///
/// On tag mismatch, `buffer` is immediately zeroized before returning
/// [`CryptoError::InvalidTag`].
///
/// # Errors
///
/// Returns [`CryptoError::InvalidTag`] if `tag` does not match.
pub fn xchacha20_poly1305_open_in_place(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    buffer: &mut [u8],
    tag: &[u8; 16],
) -> Result<(), CryptoError> {
    let mut h_nonce = [0_u8; 16];
    h_nonce.copy_from_slice(&nonce[..16]);
    let mut subkey = hchacha20(key, &h_nonce);
    let mut subnonce = [0_u8; 12];
    subnonce[4..12].copy_from_slice(&nonce[16..24]);
    let res = chacha20_poly1305_open_in_place(&subkey, &subnonce, aad, buffer, tag);
    zeroize_slice(&mut subkey);
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counter_wraps_without_panic_across_two_blocks() {
        let key = [7_u8; 32];
        let nonce = [0_u8; 12];
        let mut data = [0_u8; 128];
        chacha20_xor_in_place(&key, u32::MAX, &nonce, &mut data);
        assert!(data[..64].iter().any(|byte| *byte != 0));
        assert_ne!(&data[..64], &data[64..], "wrapped counter must advance the stream");
    }
}
