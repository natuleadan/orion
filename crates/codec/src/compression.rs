//! Bounded `gzip` and `deflate` compression/decompression preventing expansion bombs.

use alloc::vec::Vec;

use crate::error::CodecError;

/// Compresses `input` into a minimal RFC 1952 `gzip` container.
pub fn gzip_compress(input: &[u8]) -> Vec<u8> {
    let compressed = miniz_oxide::deflate::compress_to_vec(input, 6);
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
