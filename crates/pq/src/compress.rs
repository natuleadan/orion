//! Compression and byte serialization for ML-KEM (FIPS 203, sections 4-5).
//!
//! [`compress`] and [`decompress`] move coefficients between full
//! precision and `d` bits with multiply-and-shift only (no division on
//! secret data); [`byte_encode`] and [`byte_decode`] pack `d`-bit
//! values LSB-first into `32 * d` bytes.
//!
//! # Examples
//!
//! ```
//! use orion_pq::compress::{byte_decode, byte_encode, compress, decompress};
//!
//! let packed = byte_encode(&[17_i16; 256], 12);
//! assert_eq!(byte_decode(packed.as_slice(), 12)[0], 17, "round-trip");
//! assert!((decompress(compress(1000, 10), 10) - 1000).abs() <= 2, "bounded");
//! ```

use crate::ntt::Q;

/// Reciprocal multiplier: `floor(2^34 / q)`, exact for the shift below.
const DIV_MUL: u64 = (1_u64 << 34) / 3329;

/// Compresses `value` in `[0, q)` to `bits` bits (FIPS 203 equation 4.5).
///
/// Computes `round(2^bits / q * value) mod 2^bits` with the division
/// replaced by the `DIV_MUL` multiply-and-shift above.
#[must_use]
pub fn compress(value: i16, bits: u32) -> u16 {
    debug_assert!((1..=12).contains(&bits), "supported width");
    let half = (u64::from(u16::try_from(Q).unwrap_or(0)) + 1) >> 1;
    let wide = u64::from(u16::try_from(value).unwrap_or(0));
    let scaled = ((wide << bits) + half) * DIV_MUL;
    let reduced = u16::try_from(scaled >> 34).unwrap_or(0);
    reduced & mask(bits)
}

/// Decompresses a `bits`-bit `value` back toward `[0, q)` (equation 4.6).
///
/// Computes `round(q / 2^bits * value)` as
/// `((value * q) + 2^(bits - 1)) >> bits`.
#[must_use]
pub fn decompress(value: u16, bits: u32) -> i16 {
    debug_assert!((1..=12).contains(&bits), "supported width");
    let modulus = u32::from(u16::try_from(Q).unwrap_or(0));
    let scaled = u32::from(value) * modulus;
    let rounded = (scaled + (1 << bits.saturating_sub(1))) >> bits;
    i16::try_from(rounded).unwrap_or(0)
}

/// Bit mask with the low `bits` set.
fn mask(bits: u32) -> u16 {
    u16::try_from((1_u32 << bits).wrapping_sub(1)).unwrap_or(0)
}

/// Fixed-size byte string produced by [`byte_encode`].
///
/// Holds ciphertext fragments, which travel on the wire and carry no
/// expectation of confidentiality by themselves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Packed {
    /// Packed bytes (only the first [`Packed::len`] bytes are meaningful).
    bytes: [u8; 384],
    /// Meaningful length (`32 * d`).
    len: usize,
}

impl Packed {
    /// Meaningful length in bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether the string is empty (never true: `len` is at least 32).
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Borrows the meaningful prefix.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        self.bytes.split_at(self.len).0
    }
}

/// Packs 256 `bits`-bit coefficients into `32 * bits` bytes, LSB-first.
#[must_use]
pub fn byte_encode(values: &[i16; 256], bits: u32) -> Packed {
    debug_assert!((1..=12).contains(&bits), "supported width");
    byte_encode_inner(values, bits)
}

fn byte_encode_inner(values: &[i16; 256], bits: u32) -> Packed {
    let width = usize::try_from(bits).unwrap_or(0);
    let mut out = Packed { bytes: [0_u8; 384], len: 32_usize.saturating_mul(width) };
    let mut acc = 0_u32;
    let mut held = 0_u32;
    let mut pos = 0;
    for value in values {
        let limbs = u32::from(u16::try_from(*value).unwrap_or(0));
        acc |= limbs << held;
        held += bits;
        while held >= 8 {
            out.bytes[pos] = u8::try_from(acc & 0xff).unwrap_or(0);
            acc >>= 8;
            held -= 8;
            pos += 1;
        }
    }
    out
}

/// Unpacks `32 * bits` bytes into 256 `bits`-bit coefficients.
#[must_use]
pub fn byte_decode(bytes: &[u8], bits: u32) -> [i16; 256] {
    debug_assert!((1..=12).contains(&bits), "supported width");
    let want = 32_usize.saturating_mul(usize::try_from(bits).unwrap_or(0));
    debug_assert!(bytes.len() == want, "exact input length");
    let mut out = [0_i16; 256];
    let mut acc = 0_u32;
    let mut held = 0_u32;
    let mut pos = 0;
    for value in &mut out {
        while held < bits {
            acc |= u32::from(bytes[pos]) << held;
            held += 8;
            pos += 1;
        }
        *value = i16::try_from(acc & mask_u32(bits)).unwrap_or(0);
        acc >>= bits;
        held -= bits;
    }
    out
}

/// Bit mask with the low `bits` set, as `u32`.
fn mask_u32(bits: u32) -> u32 {
    (1_u32 << bits).wrapping_sub(1)
}

#[cfg(test)]
mod tests {
    use super::{byte_decode, byte_encode, compress, decompress};
    use crate::ntt::Q;

    fn oracle_compress(value: i16, bits: u32) -> u16 {
        let scaled = i64::from(value) * (1_i64 << (bits + 1)) + i64::from(Q);
        let rounded = scaled / (2 * i64::from(Q));
        u16::try_from(rounded).unwrap_or(0) & ((1_u16 << bits) - 1)
    }

    fn oracle_decompress(value: u16, bits: u32) -> i16 {
        let scaled = 2 * i64::from(value) * i64::from(Q) + (1_i64 << bits);
        i16::try_from(scaled / (2 * (1_i64 << bits))).unwrap_or(0)
    }

    #[test]
    fn compress_matches_rational_oracle() {
        for bits in [1_u32, 4, 5, 10, 11, 12] {
            for raw in 0..Q {
                assert_eq!(compress(raw, bits), oracle_compress(raw, bits), "c {raw} d{bits}");
            }
        }
    }

    #[test]
    fn decompress_matches_rational_oracle() {
        for bits in [1_u32, 4, 5, 10, 11, 12] {
            let top = 1_u16 << bits;
            let mut raw = 0;
            while raw < top {
                assert_eq!(decompress(raw, bits), oracle_decompress(raw, bits), "d {raw} d{bits}");
                raw += 1;
            }
        }
    }

    #[test]
    fn round_trip_error_stays_within_fips_bound() {
        for bits in [1_u32, 4, 5, 10, 11, 12] {
            let shift = bits + 1;
            let bound = (i64::from(Q) + (1 << shift) - 1) / (1 << shift);
            for raw in 0..Q {
                let back = decompress(compress(raw, bits), bits);
                let diff = (i64::from(back) - i64::from(raw)).rem_euclid(i64::from(Q));
                let centered = if diff > i64::from(Q) / 2 { diff - i64::from(Q) } else { diff };
                assert!(centered.abs() <= bound, "x {raw} d{bits} err {centered}");
            }
        }
    }

    #[test]
    fn byte_codec_round_trips() {
        for bits in [1_u32, 4, 5, 10, 11, 12] {
            let mut coeffs = [0_i16; 256];
            for (index, slot) in coeffs.iter_mut().enumerate() {
                let span = 1_usize << bits;
                *slot = i16::try_from(index.wrapping_mul(37) % span).unwrap_or(0);
            }
            let packed = byte_encode(&coeffs, bits);
            assert_eq!(packed.len(), 32 * usize::try_from(bits).unwrap_or(0), "length d{bits}");
            assert_eq!(byte_decode(packed.as_slice(), bits), coeffs, "round d{bits}");
        }
    }
}
