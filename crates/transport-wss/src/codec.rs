//! `#![no_std]` RFC 6455 WebSocket frame codec and handshake helpers (`wasm32`-safe).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use orion_contracts::{DomainError, ErrorKind};
use orion_crypto::rfc_compat::sha1;

const WS_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// RFC 6455 WebSocket close / protocol error codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum WssError {
 /// Incomplete frame; more bytes required.
    Incomplete,
 /// Protocol violation (`1002` — e.g. unmasked client frame, control >125B, or invalid opcode).
    ProtocolError,
 /// Invalid UTF-8 payload in text or close frame (`1007`).
    InvalidPayloadData,
 /// Payload exceeds configured maximum frame size (`1009`).
    MessageTooBig,
}

impl fmt::Display for WssError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Incomplete => f.write_str("incomplete websocket frame"),
            Self::ProtocolError => f.write_str("websocket protocol error (1002)"),
            Self::InvalidPayloadData => f.write_str("invalid utf-8 payload data (1007)"),
            Self::MessageTooBig => f.write_str("websocket frame exceeds max size (1009)"),
        }
    }
}

impl core::error::Error for WssError {}

impl From<WssError> for DomainError {
    fn from(err: WssError) -> Self {
        let (kind, code, msg) = match err {
            WssError::Incomplete => (
                ErrorKind::InvalidInput,
                "WSS_INCOMPLETE",
                "incomplete websocket frame",
            ),
            WssError::ProtocolError => (
                ErrorKind::InvalidInput,
                "WSS_PROTOCOL",
                "websocket protocol error",
            ),
            WssError::InvalidPayloadData => (
                ErrorKind::InvalidInput,
                "WSS_INVALID_PAYLOAD_DATA",
                "invalid utf-8 websocket payload",
            ),
            WssError::MessageTooBig => (
                ErrorKind::InvalidInput,
                "WSS_MESSAGE_TOO_BIG",
                "websocket frame exceeds max size",
            ),
        };
        Self::new(kind, code, msg)
    }
}

/// RFC 6455 WebSocket opcode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "closed RFC 6455 opcode set")]
pub enum WssOpcode {
 /// Continuation frame (`0x0`).
    Continuation = 0x0,
 /// UTF-8 text frame (`0x1`).
    Text = 0x1,
 /// Binary frame (`0x2`).
    Binary = 0x2,
 /// Connection close (`0x8`).
    Close = 0x8,
 /// Ping (`0x9`).
    Ping = 0x9,
 /// Pong (`0xA`).
    Pong = 0xA,
}

impl WssOpcode {
    const fn from_u8(raw: u8) -> Result<Self, WssError> {
        match raw {
            0x0 => Ok(Self::Continuation),
            0x1 => Ok(Self::Text),
            0x2 => Ok(Self::Binary),
            0x8 => Ok(Self::Close),
            0x9 => Ok(Self::Ping),
            0xA => Ok(Self::Pong),
            _ => Err(WssError::ProtocolError),
        }
    }

    const fn as_u8(self) -> u8 {
        match self {
            Self::Continuation => 0x0,
            Self::Text => 0x1,
            Self::Binary => 0x2,
            Self::Close => 0x8,
            Self::Ping => 0x9,
            Self::Pong => 0xA,
        }
    }
}

/// Decoded WebSocket frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WssFrame {
 /// Whether this is the final fragment of a message.
    pub fin: bool,
 /// Frame opcode.
    pub opcode: WssOpcode,
 /// Unmasked payload bytes.
    pub payload: Vec<u8>,
}

/// Role determining whether incoming frames must carry an RFC 6455 masking key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "RFC 6455 endpoint role")]
pub enum WssRole {
 /// Server endpoint: rejects unmasked client frames with `1002 ProtocolError`.
    Server,
 /// Client endpoint: accepts unmasked server frames.
    Client,
}

/// Pure Rust RFC 6455 frame codec (`#![no_std]` + `alloc`).
#[derive(Debug, Clone, Copy)]
pub struct WssFrameCodec {
    role: WssRole,
    max_frame_bytes: usize,
}

impl WssFrameCodec {
 /// Creates a [`WssFrameCodec`] with explicit role and max frame size.
    pub const fn new(role: WssRole, max_frame_bytes: usize) -> Self {
        Self {
            role,
            max_frame_bytes,
        }
    }

 /// Encodes a server-to-client (unmasked) or client-to-server (masked) frame.
    pub fn encode(&self, frame: &WssFrame, mask_key: Option<[u8; 4]>) -> Vec<u8> {
        let fin_bit: u8 = if frame.fin { 0x80 } else { 0x00 };
        let b0 = fin_bit | frame.opcode.as_u8();
        let mask_bit: u8 = if mask_key.is_some() { 0x80 } else { 0x00 };
        let len = frame.payload.len();

        let mut out = Vec::with_capacity(14 + len);
        out.push(b0);
        if len < 126 {
            let l_u8 = u8::try_from(len).unwrap_or(125);
            out.push(mask_bit | l_u8);
        } else if let Ok(l_u16) = u16::try_from(len) {
            out.push(mask_bit | 0x7e);
            out.extend_from_slice(&l_u16.to_be_bytes());
        } else {
            out.push(mask_bit | 0x7f);
            let l_u64 = u64::try_from(len).unwrap_or(u64::MAX);
            out.extend_from_slice(&l_u64.to_be_bytes());
        }
        if let Some(mask) = mask_key {
            out.extend_from_slice(&mask);
            for (idx, &byte) in frame.payload.iter().enumerate() {
                out.push(byte ^ mask[idx % 4]);
            }
        } else {
            out.extend_from_slice(&frame.payload);
        }
        out
    }

 /// Decodes one frame from `buf`, returning `(frame, bytes_consumed)`.
 ///
 /// # Errors
 ///
 /// Returns [`WssError::ProtocolError`] (`1002`) if a client frame is unmasked
 /// or reserved bits are set, [`WssError::MessageTooBig`] (`1009`), or [`WssError::Incomplete`].
    pub fn decode(&self, buf: &[u8]) -> Result<(WssFrame, usize), WssError> {
        if buf.len() < 2 {
            return Err(WssError::Incomplete);
        }
        let b0 = buf[0];
        let b1 = buf[1];
        if (b0 & 0x70) != 0 {
            return Err(WssError::ProtocolError);
        }
        let fin = (b0 & 0x80) != 0;
        let opcode = WssOpcode::from_u8(b0 & 0x0f)?;
        let is_control = matches!(opcode, WssOpcode::Close | WssOpcode::Ping | WssOpcode::Pong);
        if is_control && !fin {
            return Err(WssError::ProtocolError);
        }
        let masked = (b1 & 0x80) != 0;
        if (self.role == WssRole::Server && !masked) || (self.role == WssRole::Client && masked) {
            return Err(WssError::ProtocolError);
        }

        let mut pos = 2_usize;
        let len_tag = b1 & 0x7f;
        let payload_len = match len_tag.cmp(&126) {
            core::cmp::Ordering::Less => usize::from(len_tag),
            core::cmp::Ordering::Equal => {
                if buf.len() < pos + 2 {
                    return Err(WssError::Incomplete);
                }
                let l = usize::from(u16::from_be_bytes([buf[pos], buf[pos + 1]]));
                if l < 126 {
                    return Err(WssError::ProtocolError);
                }
                pos += 2;
                l
            }
            core::cmp::Ordering::Greater => {
                if buf.len() < pos + 8 {
                    return Err(WssError::Incomplete);
                }
                let raw_u64 = u64::from_be_bytes([
                    buf[pos],
                    buf[pos + 1],
                    buf[pos + 2],
                    buf[pos + 3],
                    buf[pos + 4],
                    buf[pos + 5],
                    buf[pos + 6],
                    buf[pos + 7],
                ]);
                if (raw_u64 >> 63) != 0 || u16::try_from(raw_u64).is_ok() {
                    return Err(WssError::ProtocolError);
                }
                pos += 8;
                usize::try_from(raw_u64).map_err(|_e| WssError::MessageTooBig)?
            }
        };

        if is_control && payload_len > 125 {
            return Err(WssError::ProtocolError);
        }
        if payload_len > self.max_frame_bytes {
            return Err(WssError::MessageTooBig);
        }
        let mask_len = if masked { 4_usize } else { 0_usize };
        let payload_start = pos.checked_add(mask_len).ok_or(WssError::MessageTooBig)?;
        let total_len = payload_start
            .checked_add(payload_len)
            .ok_or(WssError::MessageTooBig)?;
        if buf.len() < total_len {
            return Err(WssError::Incomplete);
        }

        let mut payload = buf[payload_start..total_len].to_vec();
        if masked {
            let mask = [buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]];
            for (idx, byte) in payload.iter_mut().enumerate() {
                *byte ^= mask[idx % 4];
            }
        }
        if opcode == WssOpcode::Close {
            validate_close_payload(&payload)?;
        } else if opcode == WssOpcode::Text && fin && core::str::from_utf8(&payload).is_err() {
            return Err(WssError::InvalidPayloadData);
        }
        Ok((
            WssFrame {
                fin,
                opcode,
                payload,
            },
            total_len,
        ))
    }
}

fn validate_close_payload(payload: &[u8]) -> Result<(), WssError> {
    if payload.len() == 1 {
        return Err(WssError::ProtocolError);
    }
    if payload.len() >= 2 {
        let code = u16::from_be_bytes([payload[0], payload[1]]);
        let allowed = matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999);
        if !allowed {
            return Err(WssError::ProtocolError);
        }
        if core::str::from_utf8(&payload[2..]).is_err() {
            return Err(WssError::InvalidPayloadData);
        }
    }
    Ok(())
}

/// Stateful RFC 6455 message reassembler handling `FIN=0` + `Continuation` and interleaved control frames.
#[derive(Debug, Clone)]
pub struct WssMessageReassembler {
    max_message_bytes: usize,
    pending_opcode: Option<WssOpcode>,
    buffer: Vec<u8>,
}

impl WssMessageReassembler {
 /// Creates a [`WssMessageReassembler`] bounded to `max_message_bytes`.
    pub const fn new(max_message_bytes: usize) -> Self {
        Self {
            max_message_bytes,
            pending_opcode: None,
            buffer: Vec::new(),
        }
    }

 /// Feeds one decoded [`WssFrame`], returning `Some(complete_message)` when ready.
 ///
 /// Control frames (`Ping`/`Pong`/`Close`) interleaved inside a fragmented message are returned
 /// immediately without disturbing the in-progress fragment buffer.
 ///
 /// # Errors
 ///
 /// Returns [`WssError::ProtocolError`] on unexpected continuation/interleaved data frames,
 /// [`WssError::MessageTooBig`] over `max_message_bytes`, or [`WssError::InvalidPayloadData`].
    pub fn push(&mut self, frame: WssFrame) -> Result<Option<WssFrame>, WssError> {
        if matches!(
            frame.opcode,
            WssOpcode::Ping | WssOpcode::Pong | WssOpcode::Close
        ) {
            return Ok(Some(frame));
        }
        if frame.opcode == WssOpcode::Continuation {
            let Some(opcode) = self.pending_opcode else {
                return Err(WssError::ProtocolError);
            };
            let next_len = self
                .buffer
                .len()
                .checked_add(frame.payload.len())
                .ok_or(WssError::MessageTooBig)?;
            if next_len > self.max_message_bytes {
                return Err(WssError::MessageTooBig);
            }
            self.buffer.extend_from_slice(&frame.payload);
            if frame.fin {
                self.pending_opcode = None;
                let assembled = core::mem::take(&mut self.buffer);
                if opcode == WssOpcode::Text && core::str::from_utf8(&assembled).is_err() {
                    return Err(WssError::InvalidPayloadData);
                }
                return Ok(Some(WssFrame {
                    fin: true,
                    opcode,
                    payload: assembled,
                }));
            }
            return Ok(None);
        }

        if self.pending_opcode.is_some() {
            return Err(WssError::ProtocolError);
        }
        if frame.payload.len() > self.max_message_bytes {
            return Err(WssError::MessageTooBig);
        }
        if frame.fin {
            return Ok(Some(frame));
        }
        self.pending_opcode = Some(frame.opcode);
        self.buffer.extend_from_slice(&frame.payload);
        Ok(None)
    }
}

/// Computes the RFC 6455 `Sec-WebSocket-Accept` Base64 header value.
pub fn compute_accept_key(client_key: &str) -> String {
    let mut input = Vec::with_capacity(client_key.len() + WS_GUID.len());
    input.extend_from_slice(client_key.trim().as_bytes());
    input.extend_from_slice(WS_GUID);
    let digest = sha1(&input);
    b64_std_encode(&digest)
}

fn b64_std_encode(input: &[u8]) -> String {
    const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut idx = 0_usize;
    while idx + 3 <= input.len() {
        let n = (u32::from(input[idx]) << 16)
            | (u32::from(input[idx + 1]) << 8)
            | u32::from(input[idx + 2]);
        out.push(char::from(TBL[usize::try_from((n >> 18) & 0x3f).unwrap_or(0)]));
        out.push(char::from(TBL[usize::try_from((n >> 12) & 0x3f).unwrap_or(0)]));
        out.push(char::from(TBL[usize::try_from((n >> 6) & 0x3f).unwrap_or(0)]));
        out.push(char::from(TBL[usize::try_from(n & 0x3f).unwrap_or(0)]));
        idx += 3;
    }
    let rem = input.len() - idx;
    if rem == 2 {
        let n = (u32::from(input[idx]) << 16) | (u32::from(input[idx + 1]) << 8);
        out.push(char::from(TBL[usize::try_from((n >> 18) & 0x3f).unwrap_or(0)]));
        out.push(char::from(TBL[usize::try_from((n >> 12) & 0x3f).unwrap_or(0)]));
        out.push(char::from(TBL[usize::try_from((n >> 6) & 0x3f).unwrap_or(0)]));
        out.push('=');
    } else if rem == 1 {
        let n = u32::from(input[idx]) << 16;
        out.push(char::from(TBL[usize::try_from((n >> 18) & 0x3f).unwrap_or(0)]));
        out.push(char::from(TBL[usize::try_from((n >> 12) & 0x3f).unwrap_or(0)]));
        out.push('=');
        out.push('=');
    }
    out
}

/// Fuzz-target entry helper for `fuzz_wss_frames`.
pub fn fuzz_parse_wss(data: &[u8]) {
    let server = WssFrameCodec::new(WssRole::Server, 65_536);
    let _ = server.decode(data);
    let client = WssFrameCodec::new(WssRole::Client, 65_536);
    let _ = client.decode(data);
}

#[cfg(test)]
mod close_code_tests {
    use super::{WssError, WssFrame, WssFrameCodec, WssOpcode, WssRole};

    fn decode_close(payload: &[u8]) -> Result<WssFrame, WssError> {
        let server = WssFrameCodec::new(WssRole::Server, 1024);
        let client = WssFrameCodec::new(WssRole::Client, 1024);
        let wire = server.encode(
            &WssFrame {
                fin: true,
                opcode: WssOpcode::Close,
                payload: payload.to_vec(),
            },
            None,
        );
        client.decode(&wire).map(|(frame, _)| frame)
    }

    #[test]
    fn close_code_allowlist_rejects_reserved_and_out_of_range() {
        for bad in [0_u16, 999, 1004, 1005, 1006, 1015, 2999, 5000, 65_535] {
            let bytes = bad.to_be_bytes();
            assert_eq!(decode_close(&bytes), Err(WssError::ProtocolError));
        }
        assert_eq!(decode_close(&[0x03]), Err(WssError::ProtocolError));
        assert_eq!(
            decode_close(&[0x03, 0xe8, 0xff, 0xfe]),
            Err(WssError::InvalidPayloadData)
        );
        for good in [1000_u16, 1001, 1002, 1003, 1007, 1011, 3000, 4999] {
            let mut payload = good.to_be_bytes().to_vec();
            payload.extend_from_slice(b"bye");
            assert!(decode_close(&payload).is_ok());
        }
        assert!(decode_close(&[]).is_ok());
    }
}
