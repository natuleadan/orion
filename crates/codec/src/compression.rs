//! Bounded `gzip` and `deflate` compression/decompression preventing expansion bombs.

use alloc::vec::Vec;

use crate::error::CodecError;

/// Compression effort level for `gzip` encoding (`1` fastest ..= `9` smallest).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum CompressionLevel {
    /// Fastest compression (`level 1`).
    Fast,
    /// Balanced default compression (`level 6`).
    #[default]
    Default,
    /// Maximum compression ratio (`level 9`).
    Best,
    /// Explicit level clamped to `1..=9`.
    Custom(u8),
}

impl CompressionLevel {
    /// Converts this policy into a `miniz_oxide` level in `1..=9`.
    #[must_use]
    pub const fn to_level(self) -> u8 {
        match self {
            Self::Fast => 1,
            Self::Default => 6,
            Self::Best => 9,
            Self::Custom(level) => {
                if level < 1 {
                    1
                } else if level > 9 {
                    9
                } else {
                    level
                }
            }
        }
    }
}

/// Compresses `input` into a minimal RFC 1952 `gzip` container at `level`.
#[must_use]
pub fn gzip_compress_with_level(input: &[u8], level: CompressionLevel) -> Vec<u8> {
    let compressed = miniz_oxide::deflate::compress_to_vec(input, level.to_level());
    let crc = crc32_ieee(input);
    let isize_le =
        u32::try_from(u64::try_from(input.len()).unwrap_or(0) % 0x1_0000_0000).unwrap_or(u32::MAX);

    let mut out = Vec::with_capacity(10 + compressed.len() + 8);
    out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0xff]);
    out.extend_from_slice(&compressed);
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&isize_le.to_le_bytes());
    out
}

/// Compresses `input` into an RFC 1950 zlib stream (the HTTP
/// `deflate` content coding) at `level`.
#[must_use]
pub fn deflate_compress_with_level(input: &[u8], level: CompressionLevel) -> Vec<u8> {
    miniz_oxide::deflate::compress_to_vec_zlib(input, level.to_level())
}

/// Compresses `input` into a minimal RFC 1952 `gzip` container.
pub fn gzip_compress(input: &[u8]) -> Vec<u8> {
    gzip_compress_with_level(input, CompressionLevel::Default)
}

/// Decompresses an RFC 1952 `gzip` payload with an explicit anti-bomb output cap.
///
/// # Errors
///
/// Returns [`CodecError::DecompressionBomb`] if headers, CRC32, length, or size cap fail.
pub fn gzip_decompress_bounded(input: &[u8], max_output_bytes: usize) -> Result<Vec<u8>, CodecError> {
    if input.len() < 18 || input[0] != 0x1f || input[1] != 0x8b || input[2] != 0x08 {
        return Err(CodecError::DecompressionBomb);
    }
    let flags = input[3];
    let mut pos = 10_usize;
    if (flags & 0x04) != 0 {
        if pos + 2 > input.len() {
            return Err(CodecError::DecompressionBomb);
        }
        let xlen = usize::from(u16::from_le_bytes([input[pos], input[pos + 1]]));
        pos = pos.saturating_add(2 + xlen);
    }
    if (flags & 0x08) != 0 {
        while pos < input.len() && input[pos] != 0 {
            pos += 1;
        }
        pos += 1;
    }
    if (flags & 0x10) != 0 {
        while pos < input.len() && input[pos] != 0 {
            pos += 1;
        }
        pos += 1;
    }
    if (flags & 0x02) != 0 {
        pos = pos.saturating_add(2);
    }
    if pos + 8 > input.len() {
        return Err(CodecError::DecompressionBomb);
    }

    let deflate_slice = &input[pos..input.len() - 8];
    let trailer = &input[input.len() - 8..];
    let expected_crc = u32::from_le_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
    let expected_len = u32::from_le_bytes([trailer[4], trailer[5], trailer[6], trailer[7]]);

    let plain = miniz_oxide::inflate::decompress_to_vec_with_limit(deflate_slice, max_output_bytes)
        .map_err(|_err| CodecError::DecompressionBomb)?;

    if crc32_ieee(&plain) != expected_crc {
        return Err(CodecError::DecompressionBomb);
    }
    let actual_len =
        u32::try_from(u64::try_from(plain.len()).unwrap_or(0) % 0x1_0000_0000).unwrap_or(u32::MAX);
    if actual_len != expected_len {
        return Err(CodecError::DecompressionBomb);
    }
    Ok(plain)
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffff_u32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = if (crc & 1) == 1 { 0xedb8_8320_u32 } else { 0 };
            crc = (crc >> 1) ^ mask;
        }
    }
    !crc
}

/// Fuzz-target entry helper for `fuzz_gzip_inflate`.
pub fn fuzz_parse_gzip(data: &[u8]) {
    let _ = gzip_decompress_bounded(data, 65_536);
}

/// Incremental `gzip` encoder buffering chunks and emitting an RFC 1952 container.
#[derive(Debug, Default, Clone)]
pub struct GzipStreamEncoder {
    buffer: Vec<u8>,
}

impl GzipStreamEncoder {
 /// Creates an empty `gzip` stream encoder.
    pub const fn new() -> Self {
        Self { buffer: Vec::new() }
    }

 /// Appends uncompressed bytes to the stream.
    pub fn write(&mut self, chunk: &[u8]) {
        self.buffer.extend_from_slice(chunk);
    }

 /// Finalizes and returns the compressed RFC 1952 `gzip` payload.
    pub fn finish(self) -> Vec<u8> {
        gzip_compress(&self.buffer)
    }
}

/// Incremental `gzip` decoder enforcing both absolute byte and expansion-ratio caps.
#[derive(Debug, Clone)]
pub struct GzipStreamDecoder {
    buffer: Vec<u8>,
    max_output_bytes: usize,
    max_expansion_ratio: usize,
}

impl GzipStreamDecoder {
 /// Creates a bounded `gzip` stream decoder.
    pub const fn new(max_output_bytes: usize, max_expansion_ratio: usize) -> Self {
        Self {
            buffer: Vec::new(),
            max_output_bytes,
            max_expansion_ratio,
        }
    }

 /// Appends compressed input bytes without exceeding `max_output_bytes`.
 ///
 /// # Errors
 ///
 /// Returns [`CodecError::SizeLimitExceeded`] if compressed input exceeds `max_output_bytes`.
    pub fn push(&mut self, chunk: &[u8]) -> Result<(), CodecError> {
        if self.buffer.len().saturating_add(chunk.len()) > self.max_output_bytes {
            return Err(CodecError::SizeLimitExceeded);
        }
        self.buffer.extend_from_slice(chunk);
        Ok(())
    }

 /// Decompresses the buffered stream while enforcing `max_output_bytes` and `max_expansion_ratio`.
 ///
 /// # Errors
 ///
 /// Returns [`CodecError::DecompressionBomb`] if corrupt or exceeding output or ratio limits.
    pub fn finish(self) -> Result<Vec<u8>, CodecError> {
        let ratio_cap = self
            .buffer
            .len()
            .saturating_mul(self.max_expansion_ratio.max(1));
        let cap = self.max_output_bytes.min(ratio_cap);
        gzip_decompress_bounded(&self.buffer, cap)
    }
}

#[cfg(test)]
mod tests {
    use super::{CompressionLevel, gzip_compress_with_level, gzip_decompress_bounded};

    #[test]
    fn compression_levels_roundtrip_and_clamp() {
        assert_eq!(CompressionLevel::Fast.to_level(), 1);
        assert_eq!(CompressionLevel::Default.to_level(), 6);
        assert_eq!(CompressionLevel::Best.to_level(), 9);
        assert_eq!(CompressionLevel::Custom(0).to_level(), 1);
        assert_eq!(CompressionLevel::Custom(42).to_level(), 9);

        let sample = b"repeated-orion-payload-".repeat(40);
        let fast = gzip_compress_with_level(&sample, CompressionLevel::Fast);
        let best = gzip_compress_with_level(&sample, CompressionLevel::Best);
        assert!(best.len() <= fast.len());
        assert_eq!(gzip_decompress_bounded(&fast, 4096).expect("fast"), sample);
        assert_eq!(gzip_decompress_bounded(&best, 4096).expect("best"), sample);
    }
}
