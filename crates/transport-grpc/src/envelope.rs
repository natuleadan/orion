//! Incremental bounded gRPC length-prefixed envelope deframer.

use std::vec::Vec;

use crate::frame::DEFAULT_MAX_GRPC_MESSAGE_BYTES;
use crate::status::GrpcStatus;

const FRAME_HEADER_LEN: usize = 5;

/// Configurable inbound and outbound message size ceilings for gRPC envelopes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvelopeLimits {
    /// Maximum decoded inbound message payload in bytes (default 4 MiB).
    pub max_recv_message_bytes: usize,
    /// Maximum outbound message payload in bytes (default 4 MiB).
    pub max_send_message_bytes: usize,
}

impl Default for EnvelopeLimits {
    fn default() -> Self {
        Self {
            max_recv_message_bytes: DEFAULT_MAX_GRPC_MESSAGE_BYTES,
            max_send_message_bytes: DEFAULT_MAX_GRPC_MESSAGE_BYTES,
        }
    }
}

/// Wire compression mode negotiated for a gRPC stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum GrpcWireEncoding {
    /// Uncompressed payloads (`compressed_flag = 0`).
    #[default]
    Identity,
    /// Gzip-compressed payloads (`compressed_flag = 1`).
    Gzip,
}

/// Streaming incremental gRPC deframer with poison-on-error semantics.
///
/// Accepts incremental byte slices of any size (down to single-byte reads), multi-frame
/// batches, strict compression-flag checks (`0` or `1`), and bounded payload ceilings.
#[derive(Debug, Clone)]
pub struct GrpcDeframer {
    limits: EnvelopeLimits,
    encoding: GrpcWireEncoding,
    buf: Vec<u8>,
    poisoned: Option<GrpcStatus>,
}

impl GrpcDeframer {
    /// Creates a new incremental deframer with `limits` and negotiated `encoding`.
    #[must_use]
    pub fn new(limits: EnvelopeLimits, encoding: GrpcWireEncoding) -> Self {
        Self {
            limits,
            encoding,
            buf: Vec::new(),
            poisoned: None,
        }
    }

    /// Returns `true` when partial buffered bytes remain waiting for more data.
    #[must_use]
    pub fn is_pending(&self) -> bool {
        !self.buf.is_empty()
    }

    /// Feeds `chunk` into the deframer and appends every completed message payload into `out`.
    ///
    /// # Errors
    ///
    /// Returns [`GrpcStatus::Internal`] on invalid compression flags or corrupt compressed bytes,
    /// and [`GrpcStatus::ResourceExhausted`] when a message exceeds `max_recv_message_bytes`.
    /// Once an error occurs, the deframer stays poisoned and repeats that error on subsequent calls.
    pub fn feed(&mut self, chunk: &[u8], out: &mut Vec<Vec<u8>>) -> Result<(), GrpcStatus> {
        if let Some(err) = self.poisoned {
            return Err(err);
        }
        let max_wire = self.wire_ceiling();
        let buffer_cap = max_wire.saturating_add(FRAME_HEADER_LEN).saturating_mul(2);
        if self.buf.len().saturating_add(chunk.len()) > buffer_cap {
            return self.poison(GrpcStatus::ResourceExhausted);
        }
        self.buf.extend_from_slice(chunk);

        let mut consumed = 0_usize;
        while self.buf.len().saturating_sub(consumed) >= FRAME_HEADER_LEN {
            let flag = self.buf[consumed];
            if flag > 1 {
                return self.poison(GrpcStatus::Internal);
            }
            if flag == 1 && matches!(self.encoding, GrpcWireEncoding::Identity) {
                return self.poison(GrpcStatus::Internal);
            }
            let raw_len = u32::from_be_bytes([
                self.buf[consumed + 1],
                self.buf[consumed + 2],
                self.buf[consumed + 3],
                self.buf[consumed + 4],
            ]);
            let msg_len = usize::try_from(raw_len).unwrap_or(usize::MAX);
            if msg_len > max_wire {
                return self.poison(GrpcStatus::ResourceExhausted);
            }
            let frame_len = FRAME_HEADER_LEN.saturating_add(msg_len);
            if self.buf.len().saturating_sub(consumed) < frame_len {
                break;
            }
            let payload_slice = &self.buf[consumed + FRAME_HEADER_LEN..consumed + frame_len];
            let decoded = if flag == 0 {
                if payload_slice.len() > self.limits.max_recv_message_bytes {
                    return self.poison(GrpcStatus::ResourceExhausted);
                }
                payload_slice.to_vec()
            } else {
                match self.decode_compressed(payload_slice) {
                    Ok(plain) => plain,
                    Err(status) => return self.poison(status),
                }
            };
            out.push(decoded);
            consumed += frame_len;
        }

        if consumed > 0 {
            let _ = self.buf.drain(..consumed);
        }
        Ok(())
    }

    /// Signals end-of-stream; fails with [`GrpcStatus::Internal`] if a truncated frame remains.
    ///
    /// # Errors
    ///
    /// Returns the poisoned status or [`GrpcStatus::Internal`] when trailing bytes remain.
    pub fn finish(&mut self) -> Result<(), GrpcStatus> {
        if let Some(err) = self.poisoned {
            return Err(err);
        }
        if !self.buf.is_empty() {
            return self.poison(GrpcStatus::Internal);
        }
        Ok(())
    }

    fn wire_ceiling(&self) -> usize {
        match self.encoding {
            GrpcWireEncoding::Identity => self.limits.max_recv_message_bytes,
            GrpcWireEncoding::Gzip => self.limits.max_recv_message_bytes.saturating_add(1_024),
        }
    }

    #[cfg(feature = "compression")]
    fn decode_compressed(&self, payload: &[u8]) -> Result<Vec<u8>, GrpcStatus> {
        if !payload.starts_with(&[0x1f, 0x8b]) {
            return Err(GrpcStatus::Internal);
        }
        orion_codec::gzip_decompress_bounded(payload, self.limits.max_recv_message_bytes).map_err(
            |err| match err {
                orion_codec::CodecError::SizeLimitExceeded | orion_codec::CodecError::DecompressionBomb => {
                    GrpcStatus::ResourceExhausted
                }
                _ => GrpcStatus::Internal,
            },
        )
    }

    #[cfg(not(feature = "compression"))]
    fn decode_compressed(&self, _payload: &[u8]) -> Result<Vec<u8>, GrpcStatus> {
        let _ = self.limits.max_recv_message_bytes;
        Err(GrpcStatus::Unimplemented)
    }

    fn poison(&mut self, status: GrpcStatus) -> Result<(), GrpcStatus> {
        self.buf.clear();
        self.poisoned = Some(status);
        Err(status)
    }
}

#[cfg(test)]
mod tests {
    use super::{EnvelopeLimits, GrpcDeframer, GrpcWireEncoding};
    use crate::frame::{GrpcCompression, encode_grpc_frame};
    use crate::status::GrpcStatus;

    #[test]
    fn deframer_handles_byte_by_byte_splits_coalesced_frames_and_poisoning() {
        let mut wire = encode_grpc_frame(GrpcCompression::Uncompressed, b"hello", 1024).expect("frame 1");
        wire.extend_from_slice(&encode_grpc_frame(GrpcCompression::Uncompressed, b"world", 1024).expect("frame 2"));

        let mut deframer = GrpcDeframer::new(EnvelopeLimits::default(), GrpcWireEncoding::Identity);
        let mut out = Vec::new();
        for &byte in &wire {
            deframer.feed(&[byte], &mut out).expect("byte feed");
        }
        deframer.finish().expect("clean eof");
        assert_eq!(out, vec![b"hello".to_vec(), b"world".to_vec()]);

        // Invalid flag byte (2) poisons the deframer.
        let mut bad = GrpcDeframer::new(EnvelopeLimits::default(), GrpcWireEncoding::Identity);
        assert_eq!(bad.feed(&[2, 0, 0, 0, 0], &mut out), Err(GrpcStatus::Internal));
        assert_eq!(bad.feed(&[], &mut out), Err(GrpcStatus::Internal));

        // Truncated frame fails on finish().
        let mut trunc = GrpcDeframer::new(EnvelopeLimits::default(), GrpcWireEncoding::Identity);
        trunc.feed(&[0, 0, 0, 0, 5, b'a'], &mut out).expect("partial buffered");
        assert!(trunc.is_pending());
        assert_eq!(trunc.finish(), Err(GrpcStatus::Internal));
    }
}
