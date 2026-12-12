//! Incremental RFC 9112 chunked transfer decoding for persistent HTTP/1.1 buffers.

use std::time::Duration;

use orion_contracts::{DomainError, ErrorKind};

use crate::http_io::read_into_buffer;
use crate::http_server::MAX_HEADER_BYTES;
use crate::http_util::bad_request;
use crate::pipeline::HttpKeepAliveBuffer;

async fn read_crlf_line<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
    buffer: &mut HttpKeepAliveBuffer,
    max_line: usize,
) -> Result<String, DomainError> {
    loop {
        if let Some(pos) = buffer.raw_buf().windows(2).position(|w| w == b"\r\n") {
            if pos > max_line {
                return Err(bad_request("chunk line too large"));
            }
            let line = std::str::from_utf8(&buffer.raw_buf()[..pos])
                .map_err(|_err| bad_request("invalid chunk line"))?
                .to_owned();
            buffer.drain_raw(pos + 2);
            return Ok(line);
        }
        if buffer.raw_buf().len() > max_line {
            return Err(bad_request("chunk line too large"));
        }
        if read_into_buffer(stream, buffer).await? == 0 {
            return Err(bad_request("truncated chunked body"));
        }
    }
}

/// Decodes a `Transfer-Encoding: chunked` body from `buffer` and `stream`.
///
/// Leaves any pipelined subsequent request bytes untouched in `buffer`.
///
/// # Errors
///
/// Returns [`DomainError`] (`PayloadTooLarge` `413`, `RequestTimeout` `408`, or `400`).
pub(crate) async fn decode_chunked_body<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
    buffer: &mut HttpKeepAliveBuffer,
    max_body: usize,
    body_budget: Duration,
) -> Result<Vec<u8>, DomainError> {
    tokio::time::timeout(body_budget, async {
        let mut out = Vec::new();
        loop {
            let size_line = read_crlf_line(stream, buffer, 1_024).await?;
            let hex_part = size_line.split(';').next().unwrap_or("").trim();
            if hex_part.is_empty() || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(bad_request("invalid chunk size"));
            }
            let chunk_len = usize::from_str_radix(hex_part, 16)
                .map_err(|_err| bad_request("invalid chunk size"))?;
            if chunk_len == 0 {
                let mut trailer_bytes = 0_usize;
                loop {
                    let trailer = read_crlf_line(stream, buffer, MAX_HEADER_BYTES).await?;
                    if trailer.is_empty() {
                        return Ok(out);
                    }
                    trailer_bytes = trailer_bytes.saturating_add(trailer.len() + 2);
                    if trailer_bytes > MAX_HEADER_BYTES {
                        return Err(bad_request("chunk trailers too large"));
                    }
                }
            }
            if out.len().saturating_add(chunk_len) > max_body {
                return Err(DomainError::new(
                    ErrorKind::PayloadTooLarge,
                    "HTTP_BODY_TOO_LARGE",
                    "request body exceeds maximum size",
                ));
            }
            let needed = chunk_len.saturating_add(2);
            while buffer.raw_buf().len() < needed {
                if read_into_buffer(stream, buffer).await? == 0 {
                    return Err(bad_request("truncated chunk payload"));
                }
            }
            if &buffer.raw_buf()[chunk_len..needed] != b"\r\n" {
                return Err(bad_request("missing chunk terminator"));
            }
            out.extend_from_slice(&buffer.raw_buf()[..chunk_len]);
            buffer.drain_raw(needed);
        }
    })
    .await
    .map_err(|_elapsed| {
        DomainError::new(
            ErrorKind::RequestTimeout,
            "HTTP_READ_BODY_TIMEOUT",
            "request body read timed out",
        )
    })?
}
