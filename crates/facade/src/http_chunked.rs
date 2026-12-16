//! Incremental RFC 9112 chunked transfer decoding for persistent HTTP/1.1 buffers.

use std::time::Duration;

use orion_contracts::{DomainError, ErrorKind};

use crate::http_io::read_into_buffer;
use crate::http_server::MAX_HEADER_BYTES;
use crate::http_util::bad_request;
use crate::pipeline::HttpKeepAliveBuffer;

/// Reads one CRLF-terminated line and returns its byte range as an owned `Vec` copy
/// only of the line payload (no intermediate `String` per line).
async fn read_crlf_line<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
    buffer: &mut HttpKeepAliveBuffer,
    max_line: usize,
) -> Result<Vec<u8>, DomainError> {
    loop {
        if let Some(pos) = buffer.raw_buf().windows(2).position(|w| w == b"\r\n") {
            if pos > max_line {
                return Err(bad_request("chunk line too large"));
            }
            let line = buffer.raw_buf()[..pos].to_vec();
            // Reject non-ASCII-printable control bytes early without str::from_utf8 allocation.
            if line.iter().any(|b| *b < 0x20 || *b == 0x7f) {
                return Err(bad_request("invalid chunk line"));
            }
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

fn parse_chunk_size(line: &[u8]) -> Result<usize, DomainError> {
    let hex_end = line.iter().position(|b| *b == b';').unwrap_or(line.len());
    let hex_part = line[..hex_end].trim_ascii();
    if hex_part.is_empty() {
        return Err(bad_request("invalid chunk size"));
    }
    let text = std::str::from_utf8(hex_part).map_err(|_err| bad_request("invalid chunk size"))?;
    usize::from_str_radix(text, 16).map_err(|_err| bad_request("invalid chunk size"))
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
            let chunk_len = parse_chunk_size(&size_line)?;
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

#[cfg(test)]
mod tests {
    use super::parse_chunk_size;
    use orion_contracts::ErrorKind;

    #[test]
    fn chunk_size_parses_hex_with_optional_extension_and_rejects_junk() {
        assert_eq!(parse_chunk_size(b"1a").expect("hex"), 26, "1a hex = 26");
        assert_eq!(parse_chunk_size(b"1A").expect("upper hex"), 26, "upper-case hex accepted");
        assert_eq!(parse_chunk_size(b"10;ext=1").expect("extension ignored"), 16, "chunk extension ignored");
        assert_eq!(parse_chunk_size(b"  2 ").expect("trimmed"), 2, "surrounding spaces trimmed");
        for bad in [&b""[..], b"zz", b"-1", b"1g", b";x"] {
            let err = parse_chunk_size(bad).expect_err("junk rejected");
            assert_eq!(err.kind(), ErrorKind::InvalidInput, "invalid chunk size is a bad request: {bad:?}");
        }
    }
}
