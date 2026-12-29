//! Zero-unsafe `#![no_std]` + `alloc` LZ4 raw-block and Frame v1.6.4 compression
//! with XXH32 verification and strict output caps.

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

/// Default maximum decompressed output size (`64 MiB`).
pub const DEFAULT_MAX_LZ4_OUT: usize = 64 * 1024 * 1024;
const LZ4_FRAME_MAGIC: u32 = 0x184D_2204;

/// Error returned by LZ4 compression or decompression.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Lz4Error {
    /// Input ended prematurely.
    Truncated,
    /// Invalid match offset (`0` or beyond current output window) or malformed frame header.
    Malformed,
    /// Frame header or content XXH32 checksum mismatch.
    ChecksumMismatch,
    /// Decompressed output exceeded `max_output_bytes`.
    OutputLimitExceeded,
}

impl fmt::Display for Lz4Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("truncated LZ4 stream"),
            Self::Malformed => f.write_str("malformed LZ4 block or frame"),
            Self::ChecksumMismatch => f.write_str("LZ4 XXH32 checksum mismatch"),
            Self::OutputLimitExceeded => f.write_str("LZ4 decompressed output exceeded limit"),
        }
    }
}

impl core::error::Error for Lz4Error {}

/// Evaluates the 32-bit XXH32 hash used by LZ4 frame headers and payload footers.
#[must_use]
pub fn xxh32(input: &[u8], seed: u32) -> u32 {
    const P1: u32 = 0x9E37_79B1;
    const P2: u32 = 0x85EB_CA77;
    const P3: u32 = 0xC2B2_AE3D;
    const P4: u32 = 0x27D4_EB2F;
    const P5: u32 = 0x1656_67B1;

    let mut idx = 0_usize;
    let mut hash = if input.len() >= 16 {
        let mut v1 = seed.wrapping_add(P1).wrapping_add(P2);
        let mut v2 = seed.wrapping_add(P2);
        let mut v3 = seed;
        let mut v4 = seed.wrapping_sub(P1);
        while idx + 16 <= input.len() {
            let lanes = [
                read_le_u32(input, idx),
                read_le_u32(input, idx + 4),
                read_le_u32(input, idx + 8),
                read_le_u32(input, idx + 12),
            ];
            v1 = v1.wrapping_add(lanes[0].wrapping_mul(P2)).rotate_left(13).wrapping_mul(P1);
            v2 = v2.wrapping_add(lanes[1].wrapping_mul(P2)).rotate_left(13).wrapping_mul(P1);
            v3 = v3.wrapping_add(lanes[2].wrapping_mul(P2)).rotate_left(13).wrapping_mul(P1);
            v4 = v4.wrapping_add(lanes[3].wrapping_mul(P2)).rotate_left(13).wrapping_mul(P1);
            idx += 16;
        }
        v1.rotate_left(1)
            .wrapping_add(v2.rotate_left(7))
            .wrapping_add(v3.rotate_left(12))
            .wrapping_add(v4.rotate_left(18))
    } else {
        seed.wrapping_add(P5)
    };

    hash = hash.wrapping_add(u32::try_from(input.len()).unwrap_or(u32::MAX));
    while idx + 4 <= input.len() {
        let lane = read_le_u32(input, idx);
        hash = hash.wrapping_add(lane.wrapping_mul(P3)).rotate_left(17).wrapping_mul(P4);
        idx += 4;
    }
    while idx < input.len() {
        hash = hash
            .wrapping_add(u32::from(input[idx]).wrapping_mul(P5))
            .rotate_left(11)
            .wrapping_mul(P1);
        idx += 1;
    }
    hash ^= hash >> 15;
    hash = hash.wrapping_mul(P2);
    hash ^= hash >> 13;
    hash = hash.wrapping_mul(P3);
    hash ^ (hash >> 16)
}

fn read_le_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

/// Compresses `input` into a raw LZ4 block.
#[must_use]
pub fn lz4_compress_block(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() + input.len() / 255 + 16);
    if input.len() < 13 {
        write_literals_only(input, &mut out);
        return out;
    }

    let mut table = vec![0_usize; 4096];
    let mut anchor = 0_usize;
    let mut pos = 0_usize;
    let match_limit = input.len().saturating_sub(5);
    let mf_limit = input.len().saturating_sub(12);

    while pos <= mf_limit {
        let h = hash4(input, pos);
        let candidate = table[h];
        table[h] = pos;
        let offset = pos.saturating_sub(candidate);
        if pos > candidate
            && offset > 0
            && offset <= 65_535
            && input[candidate..candidate + 4] == input[pos..pos + 4]
        {
            let mut match_len = 4_usize;
            while pos + match_len < match_limit
                && input[candidate + match_len] == input[pos + match_len]
            {
                match_len += 1;
            }
            let lit_len = pos - anchor;
            let token_lit = lit_len.min(15);
            let token_mat = (match_len - 4).min(15);
            let token = (u8::try_from(token_lit).unwrap_or(15) << 4)
                | u8::try_from(token_mat).unwrap_or(15);
            out.push(token);
            if lit_len >= 15 {
                write_ext_len(lit_len - 15, &mut out);
            }
            out.extend_from_slice(&input[anchor..pos]);
            let off16 = u16::try_from(offset).unwrap_or(u16::MAX);
            out.extend_from_slice(&off16.to_le_bytes());
            if match_len - 4 >= 15 {
                write_ext_len(match_len - 4 - 15, &mut out);
            }
            pos += match_len;
            anchor = pos;
        } else {
            pos += 1;
        }
    }

    if anchor < input.len() {
        write_literals_only(&input[anchor..], &mut out);
    }
    out
}

fn write_literals_only(lits: &[u8], out: &mut Vec<u8>) {
    if lits.is_empty() {
        return;
    }
    let token_lit = lits.len().min(15);
    out.push(u8::try_from(token_lit).unwrap_or(15) << 4);
    if lits.len() >= 15 {
        write_ext_len(lits.len() - 15, out);
    }
    out.extend_from_slice(lits);
}

fn write_ext_len(mut rem: usize, out: &mut Vec<u8>) {
    while rem >= 255 {
        out.push(255);
        rem -= 255;
    }
    out.push(u8::try_from(rem).unwrap_or(0));
}

fn hash4(input: &[u8], pos: usize) -> usize {
    let v = read_le_u32(input, pos);
    usize::try_from(v.wrapping_mul(2_654_435_761) >> 20).unwrap_or(0) & 0x0fff
}

/// Decompresses a raw LZ4 block enforcing `max_output_bytes`.
///
/// # Errors
///
/// Returns [`Lz4Error`] on truncated input, invalid offset, or exceeded output cap.
pub fn lz4_decompress_block(input: &[u8], max_output_bytes: usize) -> Result<Vec<u8>, Lz4Error> {
    let mut out = Vec::new();
    let mut pos = 0_usize;

    while pos < input.len() {
        let token = input[pos];
        pos += 1;

        let mut lit_len = usize::from(token >> 4);
        if lit_len == 15 {
            loop {
                let &extra = input.get(pos).ok_or(Lz4Error::Truncated)?;
                pos += 1;
                lit_len = lit_len
                    .checked_add(usize::from(extra))
                    .ok_or(Lz4Error::OutputLimitExceeded)?;
                if extra != 255 {
                    break;
                }
            }
        }
        let lit_end = pos.checked_add(lit_len).ok_or(Lz4Error::Truncated)?;
        let lits = input.get(pos..lit_end).ok_or(Lz4Error::Truncated)?;
        if out.len().saturating_add(lit_len) > max_output_bytes {
            return Err(Lz4Error::OutputLimitExceeded);
        }
        out.extend_from_slice(lits);
        pos = lit_end;

        if pos == input.len() {
            break;
        }
        let off_slice = input.get(pos..pos + 2).ok_or(Lz4Error::Truncated)?;
        pos += 2;
        let offset = usize::from(u16::from_le_bytes([off_slice[0], off_slice[1]]));
        if offset == 0 || offset > out.len() {
            return Err(Lz4Error::Malformed);
        }

        let mut match_len = usize::from(token & 0x0f) + 4;
        if (token & 0x0f) == 15 {
            loop {
                let &extra = input.get(pos).ok_or(Lz4Error::Truncated)?;
                pos += 1;
                match_len = match_len
                    .checked_add(usize::from(extra))
                    .ok_or(Lz4Error::OutputLimitExceeded)?;
                if extra != 255 {
                    break;
                }
            }
        }
        if out.len().saturating_add(match_len) > max_output_bytes {
            return Err(Lz4Error::OutputLimitExceeded);
        }
        let start = out.len() - offset;
        for src in (start..).take(match_len) {
            let b = out[src];
            out.push(b);
        }
    }
    Ok(out)
}

/// Compresses `input` into an LZ4 Frame v1.6.4 container with content XXH32 checksum.
#[must_use]
pub fn lz4_compress_frame(input: &[u8]) -> Vec<u8> {
    let mut frame = Vec::new();
    frame.extend_from_slice(&LZ4_FRAME_MAGIC.to_le_bytes());
    // FLG: version=01, B.Indep=1, C.Checksum=1 -> 0x64; BD: 64 KiB max block -> 0x40
    let desc = [0x64_u8, 0x40_u8];
    let hc = u8::try_from((xxh32(&desc, 0) >> 8) & 0xff).unwrap_or(0);
    frame.extend_from_slice(&desc);
    frame.push(hc);

    for chunk in input.chunks(64 * 1024) {
        let compressed = lz4_compress_block(chunk);
        if compressed.len() < chunk.len() {
            let sz = u32::try_from(compressed.len()).unwrap_or(0);
            frame.extend_from_slice(&sz.to_le_bytes());
            frame.extend_from_slice(&compressed);
        } else {
            let sz = u32::try_from(chunk.len()).unwrap_or(0) | 0x8000_0000;
            frame.extend_from_slice(&sz.to_le_bytes());
            frame.extend_from_slice(chunk);
        }
    }
    frame.extend_from_slice(&0_u32.to_le_bytes());
    frame.extend_from_slice(&xxh32(input, 0).to_le_bytes());
    frame
}

/// Decompresses an LZ4 Frame v1.6.4 container enforcing `max_output_bytes`.
///
/// # Errors
///
/// Returns [`Lz4Error`] on bad magic, checksum mismatch, or exceeded output cap.
pub fn lz4_decompress_frame(input: &[u8], max_output_bytes: usize) -> Result<Vec<u8>, Lz4Error> {
    if input.len() < 7 || read_le_u32(input, 0) != LZ4_FRAME_MAGIC {
        return Err(Lz4Error::Malformed);
    }
    let flg = input[4];
    if (flg >> 6) != 0b01 || (flg & 0x20) == 0 {
        return Err(Lz4Error::Malformed);
    }
    let has_block_checksum = (flg & 0x10) != 0;
    let has_content_size = (flg & 0x08) != 0;
    let has_content_checksum = (flg & 0x04) != 0;
    let has_dict_id = (flg & 0x01) != 0;

    let mut pos = 6_usize;
    let declared_content_size = if has_content_size {
        let cs = input.get(pos..pos + 8).ok_or(Lz4Error::Truncated)?;
        pos += 8;
        Some(u64::from_le_bytes([
            cs[0], cs[1], cs[2], cs[3], cs[4], cs[5], cs[6], cs[7],
        ]))
    } else {
        None
    };
    if has_dict_id {
        pos += 4;
    }
    let &hc = input.get(pos).ok_or(Lz4Error::Truncated)?;
    let expected_hc = u8::try_from((xxh32(&input[4..pos], 0) >> 8) & 0xff).unwrap_or(0);
    if hc != expected_hc {
        return Err(Lz4Error::ChecksumMismatch);
    }
    pos += 1;

    let mut out = Vec::new();
    loop {
        let size_bytes = input.get(pos..pos + 4).ok_or(Lz4Error::Truncated)?;
        pos += 4;
        let raw_size = u32::from_le_bytes([size_bytes[0], size_bytes[1], size_bytes[2], size_bytes[3]]);
        if raw_size == 0 {
            break;
        }
        let uncompressed = (raw_size & 0x8000_0000) != 0;
        let block_len = usize::try_from(raw_size & 0x7fff_ffff).map_err(|_e| Lz4Error::Malformed)?;
        let block_end = pos.checked_add(block_len).ok_or(Lz4Error::Truncated)?;
        let block = input.get(pos..block_end).ok_or(Lz4Error::Truncated)?;
        pos = block_end;
        if has_block_checksum {
            let ck = input.get(pos..pos + 4).ok_or(Lz4Error::Truncated)?;
            pos += 4;
            let got = u32::from_le_bytes([ck[0], ck[1], ck[2], ck[3]]);
            if got != xxh32(block, 0) {
                return Err(Lz4Error::ChecksumMismatch);
            }
        }
        let budget = max_output_bytes.saturating_sub(out.len());
        if uncompressed {
            if block.len() > budget {
                return Err(Lz4Error::OutputLimitExceeded);
            }
            out.extend_from_slice(block);
        } else {
            let decoded = lz4_decompress_block(block, budget)?;
            out.extend_from_slice(&decoded);
        }
    }

    if has_content_checksum {
        let ck = input.get(pos..pos + 4).ok_or(Lz4Error::Truncated)?;
        pos += 4;
        let got = u32::from_le_bytes([ck[0], ck[1], ck[2], ck[3]]);
        if got != xxh32(&out, 0) {
            return Err(Lz4Error::ChecksumMismatch);
        }
    }
    if pos != input.len() {
        return Err(Lz4Error::Malformed);
    }
    if let Some(expected_sz) = declared_content_size
        && u64::try_from(out.len()).ok() != Some(expected_sz)
    {
        return Err(Lz4Error::Malformed);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_lz4_block_and_frame_and_enforces_caps_and_checksum() {
        let data = b"orion-lz4-frame-test-".repeat(200);
        let blk = lz4_compress_block(&data);
        assert!(blk.len() < data.len());
        assert_eq!(lz4_decompress_block(&blk, DEFAULT_MAX_LZ4_OUT).expect("blk"), data);
        assert_eq!(lz4_decompress_block(&blk, 32), Err(Lz4Error::OutputLimitExceeded));

        let mut frame = lz4_compress_frame(&data);
        assert_eq!(lz4_decompress_frame(&frame, DEFAULT_MAX_LZ4_OUT).expect("frame"), data);
        // Trailing bytes rejected.
        let mut with_trailing = frame.clone();
        with_trailing.push(0x00);
        assert_eq!(
            lz4_decompress_frame(&with_trailing, DEFAULT_MAX_LZ4_OUT),
            Err(Lz4Error::Malformed)
        );
        // Dependent-block flag (B.Indep == 0) rejected.
        let mut dep_frame = frame.clone();
        dep_frame[4] &= !0x20;
        assert_eq!(
            lz4_decompress_frame(&dep_frame, DEFAULT_MAX_LZ4_OUT),
            Err(Lz4Error::Malformed)
        );
        // Flip checksum bit -> ChecksumMismatch
        let last = frame.len() - 1;
        frame[last] ^= 0x01;
        assert_eq!(lz4_decompress_frame(&frame, DEFAULT_MAX_LZ4_OUT), Err(Lz4Error::ChecksumMismatch));
    }
}
