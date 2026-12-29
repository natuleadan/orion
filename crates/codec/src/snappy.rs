//! Zero-unsafe `#![no_std]` + `alloc` Snappy raw-block and `.sz` stream compression
//! with masked CRC-32C integrity checks and explicit output caps.

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

/// Default maximum decompressed output size (`64 MiB`).
pub const DEFAULT_MAX_SNAPPY_OUT: usize = 64 * 1024 * 1024;
const SNAPPY_STREAM_ID: &[u8; 10] = b"\xff\x06\x00\x00sNaPpY";

/// Error returned by Snappy compression or decompression.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SnappyError {
    /// Input ended prematurely.
    Truncated,
    /// Invalid tag, offset, or framing header.
    Malformed,
    /// Masked CRC-32C mismatch on a framed chunk.
    ChecksumMismatch,
    /// Declared or actual decompressed output exceeded `max_output_bytes`.
    OutputLimitExceeded,
}

impl fmt::Display for SnappyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("truncated Snappy stream"),
            Self::Malformed => f.write_str("malformed Snappy block or frame"),
            Self::ChecksumMismatch => f.write_str("Snappy CRC-32C checksum mismatch"),
            Self::OutputLimitExceeded => f.write_str("Snappy output exceeded limit"),
        }
    }
}

impl core::error::Error for SnappyError {}

/// Computes the Snappy masked CRC-32C (Castagnoli) checksum.
#[must_use]
pub fn snappy_masked_crc32c(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffff_u32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0x82f6_3b78;
            } else {
                crc >>= 1;
            }
        }
    }
    let c = !crc;
    c.rotate_right(15).wrapping_add(0xa282_ead8)
}

/// Compresses `input` into a raw Snappy block.
#[must_use]
pub fn snappy_compress_block(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() + 16);
    write_varint(u64::try_from(input.len()).unwrap_or(u64::MAX), &mut out);
    if input.len() < 8 {
        emit_literal(input, &mut out);
        return out;
    }

    let mut table = vec![0_usize; 4096];
    let mut anchor = 0_usize;
    let mut pos = 0_usize;
    let limit = input.len().saturating_sub(4);

    while pos <= limit {
        let h = hash4(input, pos);
        let cand = table[h];
        table[h] = pos;
        let offset = pos.saturating_sub(cand);
        if pos > cand
            && offset > 0
            && offset <= 65_535
            && input[cand..cand + 4] == input[pos..pos + 4]
        {
            if pos > anchor {
                emit_literal(&input[anchor..pos], &mut out);
            }
            let mut matched = 4_usize;
            while pos + matched < input.len() && input[cand + matched] == input[pos + matched] {
                matched += 1;
            }
            emit_copy(offset, matched, &mut out);
            pos += matched;
            anchor = pos;
        } else {
            pos += 1;
        }
    }
    if anchor < input.len() {
        emit_literal(&input[anchor..], &mut out);
    }
    out
}

fn emit_literal(lits: &[u8], out: &mut Vec<u8>) {
    if lits.is_empty() {
        return;
    }
    let n = lits.len() - 1;
    if n < 60 {
        out.push(u8::try_from(n).unwrap_or(0) << 2);
    } else if let Ok(v8) = u8::try_from(n) {
        out.push(60 << 2);
        out.push(v8);
    } else if let Ok(v16) = u16::try_from(n) {
        out.push(61 << 2);
        out.extend_from_slice(&v16.to_le_bytes());
    } else if n < (1 << 24) {
        out.push(62 << 2);
        let b = u32::try_from(n).unwrap_or(0).to_le_bytes();
        out.extend_from_slice(&b[..3]);
    } else {
        out.push(63 << 2);
        out.extend_from_slice(&u32::try_from(n).unwrap_or(u32::MAX).to_le_bytes());
    }
    out.extend_from_slice(lits);
}

fn emit_copy(offset: usize, mut len: usize, out: &mut Vec<u8>) {
    while len > 0 {
        let take = len.min(64);
        if (4..=11).contains(&take) && offset < 2048 {
            let tag = 0x01_u8
                | (u8::try_from(take - 4).unwrap_or(0) << 2)
                | (u8::try_from(offset >> 8).unwrap_or(0) << 5);
            out.push(tag);
            out.push(u8::try_from(offset & 0xff).unwrap_or(0));
        } else {
            let tag = 0x02_u8 | (u8::try_from(take - 1).unwrap_or(0) << 2);
            out.push(tag);
            out.extend_from_slice(&u16::try_from(offset).unwrap_or(u16::MAX).to_le_bytes());
        }
        len -= take;
    }
}

fn hash4(input: &[u8], pos: usize) -> usize {
    let v = u32::from_le_bytes([input[pos], input[pos + 1], input[pos + 2], input[pos + 3]]);
    usize::try_from(v.wrapping_mul(0x1e35_a7bd) >> 20).unwrap_or(0) & 0x0fff
}

fn write_varint(mut val: u64, out: &mut Vec<u8>) {
    while val >= 0x80 {
        out.push(u8::try_from(val & 0x7f).unwrap_or(0) | 0x80);
        val >>= 7;
    }
    out.push(u8::try_from(val).unwrap_or(0));
}

fn read_varint(input: &[u8]) -> Result<(usize, usize), SnappyError> {
    let mut acc = 0_u64;
    for (idx, &b) in input.iter().enumerate().take(5) {
        let shift = u32::try_from(idx).unwrap_or(0) * 7;
        acc |= u64::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 {
            let len = usize::try_from(acc).map_err(|_e| SnappyError::OutputLimitExceeded)?;
            return Ok((len, idx + 1));
        }
    }
    Err(SnappyError::Malformed)
}

/// Decompresses a raw Snappy block enforcing `max_output_bytes` and pre-checking
/// theoretical maximum expansion before allocating.
///
/// # Errors
///
/// Returns [`SnappyError`] on malformed tags, bad offsets, or exceeded output cap.
pub fn snappy_decompress_block(input: &[u8], max_output_bytes: usize) -> Result<Vec<u8>, SnappyError> {
    let (expected_len, mut pos) = read_varint(input)?;
    if expected_len > max_output_bytes {
        return Err(SnappyError::OutputLimitExceeded);
    }
    // Pre-check: even worst-case 2-byte copy tags expand by at most 32x per compressed byte.
    let remaining_wire = input.len().saturating_sub(pos);
    if expected_len > remaining_wire.saturating_mul(32).saturating_add(64) {
        return Err(SnappyError::Malformed);
    }
    let mut out = Vec::with_capacity(expected_len);

    while pos < input.len() {
        let tag = input[pos];
        pos += 1;
        match tag & 0x03 {
            0 => {
                let len_code = usize::from(tag >> 2);
                let lit_len = if len_code < 60 {
                    len_code + 1
                } else {
                    let extra_bytes = len_code - 59;
                    let slice = input.get(pos..pos + extra_bytes).ok_or(SnappyError::Truncated)?;
                    pos += extra_bytes;
                    let mut n = 0_usize;
                    for (i, &b) in slice.iter().enumerate() {
                        n |= usize::from(b) << (i * 8);
                    }
                    n + 1
                };
                let end = pos.checked_add(lit_len).ok_or(SnappyError::Truncated)?;
                let lits = input.get(pos..end).ok_or(SnappyError::Truncated)?;
                if out.len().saturating_add(lit_len) > expected_len {
                    return Err(SnappyError::Malformed);
                }
                out.extend_from_slice(lits);
                pos = end;
            }
            1 => {
                let len = usize::from((tag >> 2) & 0x07) + 4;
                let &lo = input.get(pos).ok_or(SnappyError::Truncated)?;
                pos += 1;
                let offset = (usize::from(tag >> 5) << 8) | usize::from(lo);
                copy_from_window(&mut out, offset, len, expected_len)?;
            }
            2 => {
                let len = usize::from(tag >> 2) + 1;
                let s = input.get(pos..pos + 2).ok_or(SnappyError::Truncated)?;
                pos += 2;
                let offset = usize::from(u16::from_le_bytes([s[0], s[1]]));
                copy_from_window(&mut out, offset, len, expected_len)?;
            }
            _ => {
                let len = usize::from(tag >> 2) + 1;
                let s = input.get(pos..pos + 4).ok_or(SnappyError::Truncated)?;
                pos += 4;
                let offset = usize::try_from(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
                    .map_err(|_e| SnappyError::Malformed)?;
                copy_from_window(&mut out, offset, len, expected_len)?;
            }
        }
    }
    if out.len() != expected_len {
        return Err(SnappyError::Malformed);
    }
    Ok(out)
}

fn copy_from_window(
    out: &mut Vec<u8>,
    offset: usize,
    len: usize,
    expected_len: usize,
) -> Result<(), SnappyError> {
    if offset == 0 || offset > out.len() || out.len().saturating_add(len) > expected_len {
        return Err(SnappyError::Malformed);
    }
    let start = out.len() - offset;
    for src in (start..).take(len) {
        let b = out[src];
        out.push(b);
    }
    Ok(())
}

/// Compresses `input` into a Snappy `.sz` framed stream with masked CRC-32C chunks.
#[must_use]
pub fn snappy_compress_frame(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(SNAPPY_STREAM_ID.len() + input.len() + 16);
    out.extend_from_slice(SNAPPY_STREAM_ID);
    for chunk in input.chunks(65_536) {
        let crc = snappy_masked_crc32c(chunk);
        let compressed = snappy_compress_block(chunk);
        let (chunk_type, body) = if compressed.len() < chunk.len() {
            (0x00_u8, compressed.as_slice())
        } else {
            (0x01_u8, chunk)
        };
        let chunk_len = u32::try_from(4 + body.len()).unwrap_or(0);
        let len_bytes = chunk_len.to_le_bytes();
        out.push(chunk_type);
        out.extend_from_slice(&len_bytes[..3]);
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(body);
    }
    out
}

/// Decompresses a Snappy `.sz` framed stream enforcing `max_output_bytes` and CRC-32C.
///
/// # Errors
///
/// Returns [`SnappyError`] on missing stream header, checksum mismatch, or exceeded cap.
pub fn snappy_decompress_frame(input: &[u8], max_output_bytes: usize) -> Result<Vec<u8>, SnappyError> {
    if !input.starts_with(SNAPPY_STREAM_ID) {
        return Err(SnappyError::Malformed);
    }
    let mut pos = SNAPPY_STREAM_ID.len();
    let mut out = Vec::new();
    while pos < input.len() {
        let hdr = input.get(pos..pos + 4).ok_or(SnappyError::Truncated)?;
        pos += 4;
        let chunk_type = hdr[0];
        let chunk_len = usize::from(hdr[1]) | (usize::from(hdr[2]) << 8) | (usize::from(hdr[3]) << 16);
        let end = pos.checked_add(chunk_len).ok_or(SnappyError::Truncated)?;
        let chunk = input.get(pos..end).ok_or(SnappyError::Truncated)?;
        pos = end;

        match chunk_type {
            0xff => {
                if chunk != b"sNaPpY" {
                    return Err(SnappyError::Malformed);
                }
            }
            0x00 | 0x01 => {
                if chunk.len() < 4 {
                    return Err(SnappyError::Truncated);
                }
                let expected_crc = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                let payload = &chunk[4..];
                let budget = max_output_bytes.saturating_sub(out.len());
                let decoded = if chunk_type == 0x00 {
                    snappy_decompress_block(payload, budget)?
                } else {
                    if payload.len() > budget {
                        return Err(SnappyError::OutputLimitExceeded);
                    }
                    payload.to_vec()
                };
                if snappy_masked_crc32c(&decoded) != expected_crc {
                    return Err(SnappyError::ChecksumMismatch);
                }
                out.extend_from_slice(&decoded);
            }
            0x80..=0xfd => {}
            _ => return Err(SnappyError::Malformed),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_snappy_block_and_frame_and_rejects_bomb_and_bad_crc() {
        let data = b"orion-snappy-framing-test-".repeat(200);
        let blk = snappy_compress_block(&data);
        assert!(blk.len() < data.len());
        assert_eq!(snappy_decompress_block(&blk, DEFAULT_MAX_SNAPPY_OUT).expect("blk"), data);
        assert_eq!(snappy_decompress_block(&blk, 16), Err(SnappyError::OutputLimitExceeded));

        let mut frame = snappy_compress_frame(&data);
        assert_eq!(snappy_decompress_frame(&frame, DEFAULT_MAX_SNAPPY_OUT).expect("frame"), data);
        // Flip a bit in the 4-byte masked CRC-32C field right after the 10B stream id + 4B chunk header.
        frame[SNAPPY_STREAM_ID.len() + 4] ^= 0x01;
        assert_eq!(
            snappy_decompress_frame(&frame, DEFAULT_MAX_SNAPPY_OUT),
            Err(SnappyError::ChecksumMismatch)
        );

        // Regression: match lengths 65..=67 at small offset yield remainder 1..=3 after a 64-byte copy.
        for repeat_len in 65_usize..=70 {
            let repeated = alloc::vec![b'A'; repeat_len];
            let compressed = snappy_compress_block(&repeated);
            let restored = snappy_decompress_block(&compressed, DEFAULT_MAX_SNAPPY_OUT)
                .expect("repeated match roundtrip");
            assert_eq!(restored, repeated);
        }
    }
}
