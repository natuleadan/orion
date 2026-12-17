//! Incremental RFC 9112 chunked transfer decoding for persistent HTTP/1.1 buffers.

use std::time::Duration;

use orion_contracts::{DomainError, ErrorKind};

use crate::http_io::read_into_buffer;
use crate::http_server::MAX_HEADER_BYTES;
use crate::http_util::bad_request;
use crate::pipeline::HttpKeepAliveBuffer;

/// Ensures one CRLF-terminated line is buffered and returns its byte length excluding CRLF.
///
/// The line stays in the buffer for in-place parsing; callers consume `length + 2` bytes.
async fn ensure_crlf_line<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
    buffer: &mut HttpKeepAliveBuffer,
    max_line: usize,
) -> Result<usize, DomainError> {
    loop {
        if let Some(pos) = buffer.raw_buf().windows(2).position(|w| w == b"\r\n") {
            if pos > max_line {
                return Err(bad_request("chunk line too large"));
            }
            if buffer.raw_buf()[..pos].iter().any(|b| *b < 0x20 || *b == 0x7f) {
                return Err(bad_request("invalid chunk line"));
            }
            return Ok(pos);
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
            let size_len = ensure_crlf_line(stream, buffer, 1_024).await?;
            let chunk_len = parse_chunk_size(&buffer.raw_buf()[..size_len])?;
            buffer.drain_raw(size_len + 2);
            if chunk_len == 0 {
                let mut trailer_bytes = 0_usize;
                loop {
                    let trailer_len = ensure_crlf_line(stream, buffer, MAX_HEADER_BYTES).await?;
                    buffer.drain_raw(trailer_len + 2);
                    if trailer_len == 0 {
                        return Ok(out);
                    }
                    trailer_bytes = trailer_bytes.saturating_add(trailer_len + 2);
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
    use super::{decode_chunked_body, parse_chunk_size};
    use crate::pipeline::HttpKeepAliveBuffer;
    use orion_contracts::ErrorKind;
    use std::time::Duration;
    use tokio::io::AsyncWriteExt as _;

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

    #[test]
    fn chunked_body_decodes_in_place_with_extension_and_trailer() {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime");
        runtime.block_on(async {
            let (mut client, mut server) = tokio::io::duplex(4_096);
            client
                .write_all(b"5;ext=1\r\nhello\r\n4\r\n wor\r\n0\r\nx-t: 1\r\n\r\n")
                .await
                .expect("write chunked");
            drop(client);
            let mut buffer = HttpKeepAliveBuffer::new();
            let body = decode_chunked_body(&mut server, &mut buffer, 1_024, Duration::from_secs(2))
                .await
                .expect("chunked body");
            assert_eq!(body, b"hello wor", "payload bytes reassembled verbatim");
            assert!(buffer.raw_buf().is_empty(), "chunked framing fully consumed");
        });
    }
}
