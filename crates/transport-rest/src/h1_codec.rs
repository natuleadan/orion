//! Pure sans-I/O incremental HTTP/1.1 request decoder.
//!
//! Operates strictly on caller-provided byte slices with zero async runtime
//! or socket dependencies, supporting keep-alive pipelining, `Content-Length`,
//! chunked transfer encoding with trailers, and `Expect: 100-continue`.

#[path = "h1_codec_head.rs"]
mod head;

use core::fmt;

/// Bounds enforced by [`H1Decoder`] while parsing HTTP/1.1 streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct H1Limits {
    /// Maximum total bytes in the request line + header section.
    pub max_head_bytes: usize,
    /// Maximum number of header fields (or trailer fields).
    pub max_headers: usize,
    /// Maximum cumulative decoded body bytes per request.
    pub max_body_bytes: usize,
    /// Maximum line length for a chunk-size header.
    pub max_chunk_line_bytes: usize,
}

impl Default for H1Limits {
    fn default() -> Self {
        Self {
            max_head_bytes: 16 * 1024,
            max_headers: 100,
            max_body_bytes: 1024 * 1024,
            max_chunk_line_bytes: 128,
        }
    }
}

/// Decoded HTTP/1.1 request head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct H1RequestHead {
    /// HTTP request method token (e.g., `GET`, `POST`).
    pub method: String,
    /// Raw request target (origin-form, absolute-form, authority-form, or `*`).
    pub target: String,
    /// HTTP minor version (`0` for `HTTP/1.0`, `1` for `HTTP/1.1`).
    pub minor_version: u8,
    /// Header name-value pairs in wire order.
    pub headers: Vec<(String, String)>,
    /// Whether the connection should remain open after this request.
    pub keep_alive: bool,
}

/// Incremental output emitted by [`H1Decoder::next_step`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum H1Step {
    /// Caller must supply more bytes via [`H1Decoder::feed`].
    NeedMore,
    /// Request carried `Expect: 100-continue`; caller may emit `100 Continue`.
    ExpectContinue,
    /// Parsed request line and headers.
    RequestHead(H1RequestHead),
    /// Decoded body bytes (either fixed-length or unchunked).
    BodyChunk(Vec<u8>),
    /// Trailer headers received after the terminating `0` chunk.
    Trailers(Vec<(String, String)>),
    /// Request body and optional trailers are complete; decoder is ready for
    /// the next keep-alive request if `keep_alive` was `true`.
    Complete,
}

/// Error returned by [`H1Decoder`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum H1DecodeError {
    /// Request line is malformed or uses an unsupported HTTP version.
    InvalidRequestLine,
    /// Header or trailer line is malformed or violates RFC 9110 syntax.
    InvalidHeader,
    /// Conflicting `Content-Length` and `Transfer-Encoding` or duplicate `Content-Length`.
    SmugglingRejected,
    /// Unsupported `Transfer-Encoding` value.
    UnsupportedTransferEncoding,
    /// Header section or header count exceeded [`H1Limits`].
    HeadLimitExceeded,
    /// Body size exceeded [`H1Limits::max_body_bytes`].
    BodyLimitExceeded,
    /// Malformed chunk-size line or chunk framing.
    InvalidChunk,
    /// Missing required `Host` header on an `HTTP/1.1` request.
    MissingHost,
}

impl fmt::Display for H1DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequestLine => f.write_str("invalid HTTP/1.1 request line"),
            Self::InvalidHeader => f.write_str("invalid HTTP/1.1 header field"),
            Self::SmugglingRejected => f.write_str("ambiguous framing rejected"),
            Self::UnsupportedTransferEncoding => f.write_str("unsupported transfer-encoding"),
            Self::HeadLimitExceeded => f.write_str("HTTP/1.1 header limits exceeded"),
            Self::BodyLimitExceeded => f.write_str("HTTP/1.1 body limit exceeded"),
            Self::InvalidChunk => f.write_str("malformed chunked transfer framing"),
            Self::MissingHost => f.write_str("missing Host header in HTTP/1.1 request"),
        }
    }
}

impl std::error::Error for H1DecodeError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BodyMode {
    None,
    Fixed(usize),
    ChunkSize,
    ChunkData(usize),
    ChunkCrlf,
    Trailers,
    Done,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DecoderState {
    Head,
    ExpectContinue(BodyMode),
    Body(BodyMode),
}

/// Incremental sans-I/O HTTP/1.1 request stream decoder.
#[derive(Debug, Clone)]
pub struct H1Decoder {
    limits: H1Limits,
    buf: Vec<u8>,
    state: DecoderState,
    body_read: usize,
}

impl H1Decoder {
    /// Creates a new decoder with the provided bounds.
    #[must_use]
    pub const fn new(limits: H1Limits) -> Self {
        Self {
            limits,
            buf: Vec::new(),
            state: DecoderState::Head,
            body_read: 0,
        }
    }

    /// Appends raw wire bytes into the internal staging buffer.
    pub fn feed(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// Returns the number of unconsumed bytes buffered for the next step or request.
    #[must_use]
    pub fn buffered_len(&self) -> usize {
        self.buf.len()
    }

    /// Advances the state machine by one step.
    ///
    /// # Errors
    ///
    /// Returns [`H1DecodeError`] on malformed framing, smuggling patterns, or
    /// exceeded [`H1Limits`].
    pub fn next_step(&mut self) -> Result<H1Step, H1DecodeError> {
        match self.state {
            DecoderState::Head => self.step_head(),
            DecoderState::ExpectContinue(mode) => {
                self.state = DecoderState::Body(mode);
                Ok(H1Step::ExpectContinue)
            }
            DecoderState::Body(mode) => self.step_body(mode),
        }
    }

    fn step_head(&mut self) -> Result<H1Step, H1DecodeError> {
        let Some(end) = find_double_crlf(&self.buf) else {
            if self.buf.len() > self.limits.max_head_bytes {
                return Err(H1DecodeError::HeadLimitExceeded);
            }
            return Ok(H1Step::NeedMore);
        };
        if end + 4 > self.limits.max_head_bytes {
            return Err(H1DecodeError::HeadLimitExceeded);
        }
        let raw_head = self.buf[..end].to_vec();
        let _ = self.buf.drain(..end + 4);
        let (req_head, mode, expect_continue) = head::parse_head(&raw_head, &self.limits)?;
        self.body_read = 0;
        self.state = if expect_continue {
            DecoderState::ExpectContinue(mode)
        } else {
            DecoderState::Body(mode)
        };
        Ok(H1Step::RequestHead(req_head))
    }

    fn step_body(&mut self, mode: BodyMode) -> Result<H1Step, H1DecodeError> {
        match mode {
            BodyMode::None | BodyMode::Done => {
                self.state = DecoderState::Head;
                Ok(H1Step::Complete)
            }
            BodyMode::Fixed(remaining) => {
                if remaining == 0 {
                    self.state = DecoderState::Head;
                    return Ok(H1Step::Complete);
                }
                if self.buf.is_empty() {
                    return Ok(H1Step::NeedMore);
                }
                let take = remaining.min(self.buf.len());
                let chunk: Vec<u8> = self.buf.drain(..take).collect();
                self.body_read = self.body_read.saturating_add(take);
                self.state = DecoderState::Body(BodyMode::Fixed(remaining - take));
                Ok(H1Step::BodyChunk(chunk))
            }
            BodyMode::ChunkSize => self.step_chunk_size(),
            BodyMode::ChunkData(remaining) => {
                if self.buf.is_empty() {
                    return Ok(H1Step::NeedMore);
                }
                let take = remaining.min(self.buf.len());
                let chunk: Vec<u8> = self.buf.drain(..take).collect();
                let left = remaining - take;
                self.state = if left == 0 {
                    DecoderState::Body(BodyMode::ChunkCrlf)
                } else {
                    DecoderState::Body(BodyMode::ChunkData(left))
                };
                Ok(H1Step::BodyChunk(chunk))
            }
            BodyMode::ChunkCrlf => {
                if self.buf.len() < 2 {
                    return Ok(H1Step::NeedMore);
                }
                if &self.buf[..2] != b"\r\n" {
                    return Err(H1DecodeError::InvalidChunk);
                }
                let _ = self.buf.drain(..2);
                self.state = DecoderState::Body(BodyMode::ChunkSize);
                self.next_step()
            }
            BodyMode::Trailers => self.step_trailers(),
        }
    }

    fn step_chunk_size(&mut self) -> Result<H1Step, H1DecodeError> {
        let Some(crlf) = find_crlf(&self.buf) else {
            if self.buf.len() > self.limits.max_chunk_line_bytes {
                return Err(H1DecodeError::InvalidChunk);
            }
            return Ok(H1Step::NeedMore);
        };
        if crlf > self.limits.max_chunk_line_bytes {
            return Err(H1DecodeError::InvalidChunk);
        }
        let line =
            core::str::from_utf8(&self.buf[..crlf]).map_err(|_e| H1DecodeError::InvalidChunk)?;
        if line
            .bytes()
            .any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
        {
            return Err(H1DecodeError::InvalidChunk);
        }
        let hex_part = line
            .split(';')
            .next()
            .unwrap_or("")
            .trim_end_matches([' ', '\t']);
        if hex_part.is_empty() || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(H1DecodeError::InvalidChunk);
        }
        let size =
            usize::from_str_radix(hex_part, 16).map_err(|_e| H1DecodeError::InvalidChunk)?;
        let _ = self.buf.drain(..crlf + 2);
        if size == 0 {
            self.state = DecoderState::Body(BodyMode::Trailers);
            return self.step_trailers();
        }
        let next_total = self
            .body_read
            .checked_add(size)
            .ok_or(H1DecodeError::BodyLimitExceeded)?;
        if next_total > self.limits.max_body_bytes {
            return Err(H1DecodeError::BodyLimitExceeded);
        }
        self.body_read = next_total;
        self.state = DecoderState::Body(BodyMode::ChunkData(size));
        self.next_step()
    }

    fn step_trailers(&mut self) -> Result<H1Step, H1DecodeError> {
        if self.buf.len() >= 2 && &self.buf[..2] == b"\r\n" {
            let _ = self.buf.drain(..2);
            self.state = DecoderState::Head;
            return Ok(H1Step::Complete);
        }
        let Some(end) = find_double_crlf(&self.buf) else {
            if self.buf.len() > self.limits.max_head_bytes {
                return Err(H1DecodeError::HeadLimitExceeded);
            }
            return Ok(H1Step::NeedMore);
        };
        if end + 4 > self.limits.max_head_bytes {
            return Err(H1DecodeError::HeadLimitExceeded);
        }
        let raw = self.buf[..end].to_vec();
        let _ = self.buf.drain(..end + 4);
        let trailers = head::parse_header_lines(&raw, self.limits.max_headers)?;
        if trailers.is_empty() {
            self.state = DecoderState::Head;
            Ok(H1Step::Complete)
        } else {
            self.state = DecoderState::Body(BodyMode::Done);
            Ok(H1Step::Trailers(trailers))
        }
    }
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Fuzz-target entry helper exercising the sans-I/O HTTP/1.1 decoder.
pub fn fuzz_parse_h1_stream(data: &[u8]) {
    let mut decoder = H1Decoder::new(H1Limits::default());
    decoder.feed(data);
    for _ in 0..64 {
        match decoder.next_step() {
            Ok(H1Step::NeedMore) | Err(_) => break,
            Ok(_) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{H1DecodeError, H1Decoder, H1Limits, H1Step};

    #[test]
    fn decodes_chunked_with_expect_continue_trailers_and_complete() {
        let wire = b"POST /upload HTTP/1.1\r\n\
            Host: api.example.com\r\n\
            Transfer-Encoding: chunked\r\n\
            Expect: 100-continue\r\n\r\n\
            5;ext=1\r\nhello\r\n\
            6\r\n world\r\n\
            0\r\n\
            X-Checksum: abc123\r\n\r\n";

        let mut dec = H1Decoder::new(H1Limits::default());
        let mut body = Vec::new();
        let mut saw_head = false;
        let mut saw_expect = false;
        let mut saw_complete = false;
        let mut trailers = Vec::new();

        for &b in wire {
            dec.feed(&[b]);
            loop {
                match dec.next_step().expect("valid step") {
                    H1Step::NeedMore => break,
                    H1Step::RequestHead(h) => {
                        assert_eq!(h.method, "POST");
                        assert_eq!(h.target, "/upload");
                        assert!(h.keep_alive);
                        saw_head = true;
                    }
                    H1Step::ExpectContinue => saw_expect = true,
                    H1Step::BodyChunk(c) => body.extend_from_slice(&c),
                    H1Step::Trailers(t) => trailers = t,
                    H1Step::Complete => saw_complete = true,
                }
            }
        }
        assert!(saw_head && saw_expect && saw_complete);
        assert_eq!(body, b"hello world");
        assert_eq!(
            trailers,
            vec![(String::from("X-Checksum"), String::from("abc123"))]
        );
    }

    #[test]
    fn rejects_cl_te_smuggling_missing_host_and_oversized_trailers() {
        let mut dec = H1Decoder::new(H1Limits::default());
        dec.feed(
            b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n",
        );
        assert_eq!(dec.next_step(), Err(H1DecodeError::SmugglingRejected));

        let mut no_host = H1Decoder::new(H1Limits::default());
        no_host.feed(b"GET / HTTP/1.1\r\n\r\n");
        assert_eq!(no_host.next_step(), Err(H1DecodeError::MissingHost));

        let mut small = H1Decoder::new(H1Limits {
            max_head_bytes: 64,
            ..H1Limits::default()
        });
        small.feed(b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-Long: 012345678901234567890123456789012345678901234567890123456789\r\n\r\n");
        assert!(matches!(small.next_step(), Ok(H1Step::RequestHead(_))));
        assert_eq!(small.next_step(), Err(H1DecodeError::HeadLimitExceeded));
    }

    #[test]
    fn supports_keep_alive_pipelining() {
        let mut dec = H1Decoder::new(H1Limits::default());
        dec.feed(
            b"GET /one HTTP/1.1\r\nHost: a\r\n\r\nPOST /two HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\nok",
        );
        assert!(matches!(dec.next_step(), Ok(H1Step::RequestHead(h)) if h.target == "/one"));
        assert_eq!(dec.next_step(), Ok(H1Step::Complete));
        assert!(matches!(dec.next_step(), Ok(H1Step::RequestHead(h)) if h.target == "/two"));
        assert_eq!(dec.next_step(), Ok(H1Step::BodyChunk(b"ok".to_vec())));
        assert_eq!(dec.next_step(), Ok(H1Step::Complete));
        assert_eq!(dec.buffered_len(), 0);
    }
}
