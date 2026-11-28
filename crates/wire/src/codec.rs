//! Canonical LEB128, `ZigZag`, COBS (`0x00` sentinel), CRC-32C, and strict TLV subset.

use crate::error::WireError;

/// Maximum allowed TLV nesting depth.
pub const MAX_TLV_DEPTH: usize = 8;

/// Encodes `value` as canonical unsigned LEB128 into `out`, returning bytes written.
///
/// # Errors
///
/// Returns [`WireError::BufferTooSmall`] if `out` cannot hold the encoded bytes.
pub fn encode_varint_u64(mut value: u64, out: &mut [u8]) -> Result<usize, WireError> {
    let mut idx = 0_usize;
    loop {
        if idx >= out.len() {
            return Err(WireError::BufferTooSmall {
                required: idx + 1,
                available: out.len(),
            });
        }
        let low = u8::try_from(value & 0x7f).unwrap_or(0);
        value >>= 7;
        if value == 0 {
            out[idx] = low;
            return Ok(idx + 1);
        }
        out[idx] = low | 0x80;
        idx += 1;
    }
}

/// Decodes a canonical `u64` LEB128 varint (max 10 bytes, rejects overlong encodings).
///
/// # Errors
///
/// Returns [`WireError::Truncated`] or [`WireError::InvalidVarint`].
pub fn decode_varint_u64(input: &[u8]) -> Result<(u64, usize), WireError> {
    let mut acc = 0_u64;
    let mut shift = 0_u32;
    for (idx, &byte) in input.iter().enumerate() {
        if idx >= 10 {
            return Err(WireError::InvalidVarint);
        }
        let low = u64::from(byte & 0x7f);
        if idx == 9 && low > 1 {
            return Err(WireError::InvalidVarint);
        }
        if byte < 0x80 && idx > 0 && byte == 0 {
            return Err(WireError::InvalidVarint);
        }
        acc |= low << shift;
        if byte < 0x80 {
            return Ok((acc, idx + 1));
        }
        shift += 7;
    }
    Err(WireError::Truncated)
}

/// Decodes a canonical `u32` LEB128 varint (max 5 bytes).
///
/// # Errors
///
/// Returns [`WireError::InvalidVarint`] or [`WireError::Truncated`].
pub fn decode_varint_u32(input: &[u8]) -> Result<(u32, usize), WireError> {
    let (v, used) = decode_varint_u64(input)?;
    if used > 5 {
        return Err(WireError::InvalidVarint);
    }
    let val = u32::try_from(v).map_err(|_e| WireError::InvalidVarint)?;
    Ok((val, used))
}

/// ZigZag-encodes a signed `i64` into an unsigned `u64`.
pub const fn zigzag_encode_i64(n: i64) -> u64 {
    u64::from_le_bytes(((n << 1) ^ (n >> 63)).to_le_bytes())
}

/// ZigZag-decodes an unsigned `u64` back into `i64`.
pub const fn zigzag_decode_i64(n: u64) -> i64 {
    let signed = i64::from_le_bytes((n >> 1).to_le_bytes());
    let mask = -(i64::from_le_bytes((n & 1).to_le_bytes()));
    signed ^ mask
}

/// Pure software CRC-32C (Castagnoli) checksum.
pub fn crc32c(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffff_u32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = if (crc & 1) == 1 { 0x82f6_3b78_u32 } else { 0 };
            crc = (crc >> 1) ^ mask;
        }
    }
    !crc
}

/// Pure software CRC-16/CCITT-FALSE checksum for compact sensor profiles.
pub fn crc16_ccitt(data: &[u8]) -> u16 {
    let mut crc = 0xffff_u16;
    for &byte in data {
        crc ^= u16::from(byte) << 8;
        for _ in 0..8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

/// Appends a 4-byte little-endian CRC-32C trailer after `buf[..payload_len]`.
///
/// # Errors
///
/// Returns [`WireError::BufferTooSmall`] if `buf` lacks 4 trailing bytes.
pub fn append_crc32c(buf: &mut [u8], payload_len: usize) -> Result<usize, WireError> {
    let total = payload_len.saturating_add(4);
    if buf.len() < total {
        return Err(WireError::BufferTooSmall {
            required: total,
            available: buf.len(),
        });
    }
    let crc = crc32c(&buf[..payload_len]);
    buf[payload_len..total].copy_from_slice(&crc.to_le_bytes());
    Ok(total)
}

/// Verifies a 4-byte little-endian CRC-32C trailer, returning the payload slice.
///
/// # Errors
///
/// Returns [`WireError::Truncated`] or [`WireError::CrcMismatch`].
pub fn verify_crc32c(frame: &[u8]) -> Result<&[u8], WireError> {
    if frame.len() < 4 {
        return Err(WireError::Truncated);
    }
    let data_len = frame.len() - 4;
    let expected = u32::from_le_bytes([
        frame[data_len],
        frame[data_len + 1],
        frame[data_len + 2],
        frame[data_len + 3],
    ]);
    if crc32c(&frame[..data_len]) != expected {
        return Err(WireError::CrcMismatch);
    }
    Ok(&frame[..data_len])
}

/// Appends a 2-byte little-endian CRC-16/CCITT trailer after `buf[..payload_len]`.
///
/// # Errors
///
/// Returns [`WireError::BufferTooSmall`] if `buf` lacks 2 trailing bytes.
pub fn append_crc16(buf: &mut [u8], payload_len: usize) -> Result<usize, WireError> {
    let total = payload_len.saturating_add(2);
    if buf.len() < total {
        return Err(WireError::BufferTooSmall {
            required: total,
            available: buf.len(),
        });
    }
    let crc = crc16_ccitt(&buf[..payload_len]);
    buf[payload_len..total].copy_from_slice(&crc.to_le_bytes());
    Ok(total)
}

/// Verifies a 2-byte little-endian CRC-16/CCITT trailer, returning the payload slice.
///
/// # Errors
///
/// Returns [`WireError::Truncated`] or [`WireError::CrcMismatch`].
pub fn verify_crc16(frame: &[u8]) -> Result<&[u8], WireError> {
    if frame.len() < 2 {
        return Err(WireError::Truncated);
    }
    let data_len = frame.len() - 2;
    let expected = u16::from_le_bytes([frame[data_len], frame[data_len + 1]]);
    if crc16_ccitt(&frame[..data_len]) != expected {
        return Err(WireError::CrcMismatch);
    }
    Ok(&frame[..data_len])
}

/// Encodes `src` with COBS (without trailing `0x00` delimiter) into `dst`.
///
/// # Errors
///
/// Returns [`WireError::BufferTooSmall`] if `dst` is too small.
#[cfg(feature = "framing-cobs")]
pub fn cobs_encode(src: &[u8], dst: &mut [u8]) -> Result<usize, WireError> {
    let max_needed = src.len() + src.len() / 254 + 1;
    if dst.len() < max_needed {
        return Err(WireError::BufferTooSmall {
            required: max_needed,
            available: dst.len(),
        });
    }
    let mut read_idx = 0_usize;
    let mut write_idx = 1_usize;
    let mut code_idx = 0_usize;
    let mut code = 1_u8;

    while read_idx < src.len() {
        if src[read_idx] == 0 {
            dst[code_idx] = code;
            code = 1;
            code_idx = write_idx;
            write_idx += 1;
            read_idx += 1;
        } else {
            dst[write_idx] = src[read_idx];
            write_idx += 1;
            read_idx += 1;
            code += 1;
            if code == 0xff {
                dst[code_idx] = code;
                code = 1;
                code_idx = write_idx;
                write_idx += 1;
            }
        }
    }
    dst[code_idx] = code;
    Ok(write_idx)
}

/// Decodes COBS-encoded `src` (without trailing `0x00` delimiter) into `dst`.
///
/// # Errors
///
/// Returns [`WireError::InvalidCobs`] or [`WireError::BufferTooSmall`].
#[cfg(feature = "framing-cobs")]
pub fn cobs_decode(src: &[u8], dst: &mut [u8]) -> Result<usize, WireError> {
    if src.is_empty() {
        return Err(WireError::InvalidCobs);
    }
    let mut r = 0_usize;
    let mut w = 0_usize;
    while r < src.len() {
        let code = src[r];
        if code == 0 {
            return Err(WireError::InvalidCobs);
        }
        r += 1;
        let data_len = usize::from(code - 1);
        if r + data_len > src.len() {
            return Err(WireError::InvalidCobs);
        }
        if w + data_len > dst.len() {
            return Err(WireError::BufferTooSmall {
                required: w + data_len,
                available: dst.len(),
            });
        }
        for _ in 0..data_len {
            if src[r] == 0 {
                return Err(WireError::InvalidCobs);
            }
            dst[w] = src[r];
            r += 1;
            w += 1;
        }
        if code < 0xff && r < src.len() {
            if w >= dst.len() {
                return Err(WireError::BufferTooSmall {
                    required: w + 1,
                    available: dst.len(),
                });
            }
            dst[w] = 0;
            w += 1;
        }
    }
    Ok(w)
}

/// Strict TLV wire types (`0` `Varint`, `1` `Fixed64`, `2` `LengthDelimited`, `5` `Fixed32`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "closed 4-type TLV wire subset")]
pub enum TlvWireType {
 /// Canonical LEB128 varint.
    Varint = 0,
 /// 64-bit little-endian fixed value.
    Fixed64 = 1,
 /// Length-delimited byte slice.
    LengthDelimited = 2,
 /// 32-bit little-endian fixed value.
    Fixed32 = 5,
}

impl TlvWireType {
 /// Decodes a wire type tag (`0..=7`).
 ///
 /// # Errors
 ///
 /// Returns [`WireError::InvalidWireType`] for groups or reserved types (`3`, `4`, `6`, `7`).
    pub const fn from_u8(raw: u8) -> Result<Self, WireError> {
        match raw {
            0 => Ok(Self::Varint),
            1 => Ok(Self::Fixed64),
            2 => Ok(Self::LengthDelimited),
            5 => Ok(Self::Fixed32),
            _ => Err(WireError::InvalidWireType),
        }
    }
}

/// Validates a strict TLV payload without heap allocation, enforcing `depth <= MAX_TLV_DEPTH`.
///
/// # Errors
///
/// Returns [`WireError`] on forbidden wire types, truncation, or excessive depth.
pub fn validate_tlv_slice(mut input: &[u8], depth: usize) -> Result<usize, WireError> {
    if depth > MAX_TLV_DEPTH {
        return Err(WireError::DepthExceeded);
    }
    let mut fields = 0_usize;
    while !input.is_empty() {
        let (tag, tag_len) = decode_varint_u32(input)?;
        input = &input[tag_len..];
        let wt = TlvWireType::from_u8(u8::try_from(tag & 0x07).unwrap_or(7))?;
        match wt {
            TlvWireType::Varint => {
                let (_, vlen) = decode_varint_u64(input)?;
                input = &input[vlen..];
            }
            TlvWireType::Fixed64 => {
                if input.len() < 8 {
                    return Err(WireError::Truncated);
                }
                input = &input[8..];
            }
            TlvWireType::Fixed32 => {
                if input.len() < 4 {
                    return Err(WireError::Truncated);
                }
                input = &input[4..];
            }
            TlvWireType::LengthDelimited => {
                let (len_u32, tag_bytes) = decode_varint_u32(input)?;
                input = &input[tag_bytes..];
                let field_len = usize::try_from(len_u32).map_err(|_e| WireError::FrameTooLarge)?;
                if input.len() < field_len {
                    return Err(WireError::Truncated);
                }
                input = &input[field_len..];
            }
        }
        fields += 1;
    }
    Ok(fields)
}

/// Validates that a TLV length-delimited byte slice is valid UTF-8.
///
/// # Errors
///
/// Returns [`WireError::InvalidUtf8`] on malformed UTF-8 sequences.
pub fn validate_tlv_utf8_string(input: &[u8]) -> Result<&str, WireError> {
    core::str::from_utf8(input).map_err(|_e| WireError::InvalidUtf8)
}

/// Computes `HMAC-SHA256(key, frame)` for opt-in `wire/hmac` frame authentication.
///
/// Available only with `feature = "hmac"` (`-> orion-crypto`), keeping the default
/// `no_std` core free of crypto for bare-metal profiles.
#[cfg(feature = "hmac")]
pub fn frame_hmac(key: &[u8; 32], frame: &[u8]) -> [u8; 32] {
    orion_crypto::hmac_sha256(key, frame)
}

/// Verifies `HMAC-SHA256(key, frame)` in constant time.
///
/// # Errors
///
/// Returns [`WireError::HmacMismatch`] when the tag does not match.
#[cfg(feature = "hmac")]
pub fn verify_frame_hmac(key: &[u8; 32], frame: &[u8], tag: &[u8; 32]) -> Result<(), WireError> {
    let expected = orion_crypto::hmac_sha256(key, frame);
    if !orion_crypto::ct_eq(&expected, tag) {
        return Err(WireError::HmacMismatch);
    }
    Ok(())
}
