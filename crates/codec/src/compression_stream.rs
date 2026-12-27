//! Incremental streaming `gzip` encoder and bounded decoder.

use alloc::boxed::Box;
use alloc::vec::Vec;

use miniz_oxide::deflate::core::{
    CompressorOxide, TDEFLFlush, TDEFLStatus, compress_to_output,
    create_comp_flags_from_zip_params,
};
use miniz_oxide::inflate::stream::{InflateState, inflate};

use crate::compression::{CompressionLevel, crc32_update, parse_gzip_header_len};
use crate::error::CodecError;

const GZIP_HEADER: [u8; 10] = [0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0xff];

/// Incremental RFC 1952 `gzip` encoder compressing chunks as they arrive
/// without retaining the uncompressed payload in memory.
pub struct GzipStreamEncoder {
    compressor: Option<Box<CompressorOxide>>,
    out: Vec<u8>,
    crc: u32,
    raw_len: u32,
    level: CompressionLevel,
}

impl core::fmt::Debug for GzipStreamEncoder {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GzipStreamEncoder")
            .field("compressed_bytes", &self.out.len())
            .field("raw_len", &self.raw_len)
            .field("level", &self.level)
            .finish_non_exhaustive()
    }
}

impl Default for GzipStreamEncoder {
    fn default() -> Self {
        Self::new()
    }
}

impl GzipStreamEncoder {
    /// Creates an empty `gzip` stream encoder at [`CompressionLevel::Default`].
    #[must_use]
    pub const fn new() -> Self {
        Self::with_level(CompressionLevel::Default)
    }

    /// Creates an empty `gzip` stream encoder with an explicit [`CompressionLevel`].
    #[must_use]
    pub const fn with_level(level: CompressionLevel) -> Self {
        Self {
            compressor: None,
            out: Vec::new(),
            crc: 0xffff_ffff_u32,
            raw_len: 0,
            level,
        }
    }

    fn ensure_started(&mut self) -> &mut CompressorOxide {
        if self.out.is_empty() {
            self.out.extend_from_slice(&GZIP_HEADER);
        }
        let level = self.level;
        self.compressor.get_or_insert_with(|| {
            let flags = create_comp_flags_from_zip_params(i32::from(level.to_level()), -15, 0);
            Box::new(CompressorOxide::new(flags))
        })
    }

    /// Incrementally compresses `chunk` into the output stream and updates CRC32.
    pub fn write(&mut self, chunk: &[u8]) {
        if chunk.is_empty() {
            return;
        }
        self.crc = crc32_update(self.crc, chunk);
        let chunk_len = u32::try_from(u64::try_from(chunk.len()).unwrap_or(0) % 0x1_0000_0000)
            .unwrap_or(u32::MAX);
        self.raw_len = self.raw_len.wrapping_add(chunk_len);

        let _ = self.ensure_started();
        let Some(compressor) = self.compressor.as_mut() else {
            return;
        };
        let out = &mut self.out;
        let mut offset = 0_usize;
        while offset < chunk.len() {
            let (status, consumed) = compress_to_output(
                compressor,
                &chunk[offset..],
                TDEFLFlush::None,
                |bytes: &[u8]| {
                    out.extend_from_slice(bytes);
                    true
                },
            );
            offset += consumed;
            if consumed == 0 || matches!(status, TDEFLStatus::Done | TDEFLStatus::PutBufFailed) {
                break;
            }
        }
    }

    /// Finalizes the deflate stream and returns the complete RFC 1952 `gzip` payload.
    #[must_use]
    pub fn finish(mut self) -> Vec<u8> {
        let _ = self.ensure_started();
        if let Some(compressor) = self.compressor.as_mut() {
            let out = &mut self.out;
            loop {
                let (status, _) = compress_to_output(
                    compressor,
                    &[],
                    TDEFLFlush::Finish,
                    |bytes: &[u8]| {
                        out.extend_from_slice(bytes);
                        true
                    },
                );
                if matches!(status, TDEFLStatus::Done | TDEFLStatus::PutBufFailed) {
                    break;
                }
            }
        }
        let final_crc = !self.crc;
        self.out.extend_from_slice(&final_crc.to_le_bytes());
        self.out.extend_from_slice(&self.raw_len.to_le_bytes());
        self.out
    }
}

/// Incremental `gzip` decoder inflating chunks during [`Self::push`] and
/// enforcing both absolute byte and expansion-ratio caps.
pub struct GzipStreamDecoder {
    state: Option<Box<InflateState>>,
    header_buf: Vec<u8>,
    out: Vec<u8>,
    trailer: Vec<u8>,
    crc: u32,
    compressed_bytes: usize,
    header_parsed: bool,
    stream_ended: bool,
    max_output_bytes: usize,
    max_expansion_ratio: usize,
}

impl core::fmt::Debug for GzipStreamDecoder {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GzipStreamDecoder")
            .field("compressed_bytes", &self.compressed_bytes)
            .field("decompressed_bytes", &self.out.len())
            .field("max_output_bytes", &self.max_output_bytes)
            .field("max_expansion_ratio", &self.max_expansion_ratio)
            .finish_non_exhaustive()
    }
}

impl GzipStreamDecoder {
    /// Creates a bounded `gzip` stream decoder.
    #[must_use]
    pub const fn new(max_output_bytes: usize, max_expansion_ratio: usize) -> Self {
        Self {
            state: None,
            header_buf: Vec::new(),
            out: Vec::new(),
            trailer: Vec::new(),
            crc: 0xffff_ffff_u32,
            compressed_bytes: 0,
            header_parsed: false,
            stream_ended: false,
            max_output_bytes,
            max_expansion_ratio,
        }
    }

    /// Feeds compressed bytes into the decoder, inflating incrementally and
    /// failing immediately if `max_output_bytes` or input size limits are exceeded.
    ///
    /// # Errors
    ///
    /// Returns [`CodecError::SizeLimitExceeded`] if compressed input exceeds `max_output_bytes`,
    /// or [`CodecError::DecompressionBomb`] if the stream is corrupt or exceeds `max_output_bytes`.
    pub fn push(&mut self, chunk: &[u8]) -> Result<(), CodecError> {
        let next_in = self.compressed_bytes.saturating_add(chunk.len());
        if next_in > self.max_output_bytes {
            return Err(CodecError::SizeLimitExceeded);
        }
        self.compressed_bytes = next_in;
        if chunk.is_empty() {
            return Ok(());
        }
        if !self.header_parsed {
            self.header_buf.extend_from_slice(chunk);
            if self.header_buf.len() < 10 {
                return Ok(());
            }
            if self.header_buf[0] != 0x1f
                || self.header_buf[1] != 0x8b
                || self.header_buf[2] != 0x08
            {
                return Err(CodecError::DecompressionBomb);
            }
            let Some(header_len) = parse_gzip_header_len(&self.header_buf) else {
                return Ok(());
            };
            let rest = self.header_buf.split_off(header_len);
            self.header_buf = Vec::new();
            self.header_parsed = true;
            return self.feed_deflate(&rest);
        }
        self.feed_deflate(chunk)
    }

    fn feed_deflate(&mut self, input: &[u8]) -> Result<(), CodecError> {
        if self.stream_ended {
            self.trailer.extend_from_slice(input);
            if self.trailer.len() > 8 {
                return Err(CodecError::DecompressionBomb);
            }
            return Ok(());
        }
        let state = self
            .state
            .get_or_insert_with(|| InflateState::new_boxed(miniz_oxide::DataFormat::Raw));
        let mut consumed = 0_usize;
        let mut scratch = [0_u8; 4096];
        while consumed < input.len() {
            let res = inflate(
                state,
                &input[consumed..],
                &mut scratch,
                miniz_oxide::MZFlush::None,
            );
            consumed += res.bytes_consumed;
            if res.bytes_written > 0 {
                if self.out.len().saturating_add(res.bytes_written) > self.max_output_bytes {
                    return Err(CodecError::DecompressionBomb);
                }
                let produced = &scratch[..res.bytes_written];
                self.crc = crc32_update(self.crc, produced);
                self.out.extend_from_slice(produced);
            }
            match res.status {
                Ok(miniz_oxide::MZStatus::StreamEnd) => {
                    self.stream_ended = true;
                    let remaining = &input[consumed..];
                    self.trailer.extend_from_slice(remaining);
                    if self.trailer.len() > 8 {
                        return Err(CodecError::DecompressionBomb);
                    }
                    break;
                }
                Ok(_) if res.bytes_consumed == 0 && res.bytes_written == 0 => break,
                Ok(_) => {}
                Err(_) => return Err(CodecError::DecompressionBomb),
            }
        }
        Ok(())
    }

    /// Validates the RFC 1952 trailer (CRC32 + ISIZE) and expansion ratio,
    /// returning the decompressed payload.
    ///
    /// # Errors
    ///
    /// Returns [`CodecError::DecompressionBomb`] if truncated, corrupt, or exceeding ratio caps.
    pub fn finish(self) -> Result<Vec<u8>, CodecError> {
        if !self.header_parsed || !self.stream_ended || self.trailer.len() != 8 {
            return Err(CodecError::DecompressionBomb);
        }
        let ratio_cap = self
            .compressed_bytes
            .saturating_mul(self.max_expansion_ratio.max(1));
        if self.out.len() > self.max_output_bytes.min(ratio_cap) {
            return Err(CodecError::DecompressionBomb);
        }
        let expected_crc = u32::from_le_bytes([
            self.trailer[0],
            self.trailer[1],
            self.trailer[2],
            self.trailer[3],
        ]);
        let expected_len = u32::from_le_bytes([
            self.trailer[4],
            self.trailer[5],
            self.trailer[6],
            self.trailer[7],
        ]);
        if !self.crc != expected_crc {
            return Err(CodecError::DecompressionBomb);
        }
        let actual_len =
            u32::try_from(u64::try_from(self.out.len()).unwrap_or(0) % 0x1_0000_0000)
                .unwrap_or(u32::MAX);
        if actual_len != expected_len {
            return Err(CodecError::DecompressionBomb);
        }
        Ok(self.out)
    }
}

#[cfg(test)]
mod tests {
    use super::{GzipStreamDecoder, GzipStreamEncoder};
    use crate::error::CodecError;

    #[test]
    fn incremental_encoder_and_decoder_roundtrip_across_small_chunks() {
        let mut enc = GzipStreamEncoder::new();
        let mut expected = alloc::vec::Vec::new();
        for i in 0..32_u8 {
            let chunk = [b'a' + (i % 26); 64];
            enc.write(&chunk);
            expected.extend_from_slice(&chunk);
        }
        let compressed = enc.finish();

        let mut dec = GzipStreamDecoder::new(4096, 100);
        for slice in compressed.chunks(7) {
            dec.push(slice).expect("chunk inflates cleanly");
        }
        assert_eq!(dec.finish().expect("valid trailer"), expected);
    }

    #[test]
    fn incremental_decoder_rejects_bomb_during_push_before_finish() {
        let bomb = crate::compression::gzip_compress(&alloc::vec![b'Z'; 4096]);
        let mut dec = GzipStreamDecoder::new(512, 100);
        let mut rejected = false;
        for slice in bomb.chunks(8) {
            if matches!(dec.push(slice), Err(CodecError::DecompressionBomb)) {
                rejected = true;
                break;
            }
        }
        assert!(rejected, "decompression bomb must fail early during push()");
    }
}
