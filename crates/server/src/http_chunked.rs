//! Incremental RFC 9112 chunked transfer decoding for persistent HTTP/1.1 buffers.

use std::time::Duration;

use orion_contracts::{DomainError, ErrorKind};

use crate::http_io::{read_into_buffer, validate_header_line_borrowed};
use orion_mux::http_util::{bad_request, headers_too_large, is_tchar};
use crate::pipeline::HttpKeepAliveBuffer;

#[derive(Clone, Copy)]
enum LineLimit {
    BadRequest,
    HeadersTooLarge,
}

/// Ensures one CRLF-terminated line is buffered and returns its byte length excluding CRLF.
///
/// The line stays in the buffer for in-place parsing; callers consume `length + 2` bytes.
async fn ensure_crlf_line<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
    buffer: &mut HttpKeepAliveBuffer,
    max_line: usize,
    limit: LineLimit,
) -> Result<usize, DomainError> {
    let too_large = || match limit {
        LineLimit::BadRequest => bad_request("chunk line too large"),
        LineLimit::HeadersTooLarge => headers_too_large("chunk line too large"),
    };
    loop {
        if let Some(pos) = buffer.raw_buf().windows(2).position(|w| w == b"\r\n") {
            if pos > max_line {
                return Err(too_large());
            }
            if buffer.raw_buf()[..pos].iter().any(|b| (*b < 0x20 && *b != b'\t') || *b == 0x7f) {
                return Err(bad_request("invalid chunk line"));
            }
            return Ok(pos);
        }
        if buffer.raw_buf().len() > max_line {
            return Err(too_large());
        }
        if read_into_buffer(stream, buffer).await? == 0 {
            return Err(bad_request("truncated chunked body"));
        }
    }
}

fn parse_chunk_size(line: &[u8]) -> Result<usize, DomainError> {
    let hex_end = line.iter().position(|b| *b == b';').unwrap_or(line.len());
    let mut hex_part = &line[..hex_end];
    if hex_end < line.len() {
        while hex_part.last().is_some_and(|b| *b == b' ' || *b == b'\t') {
            hex_part = &hex_part[..hex_part.len() - 1];
        }
    }
    if hex_part.is_empty() || !hex_part.iter().all(u8::is_ascii_hexdigit) {
        return Err(bad_request("invalid chunk size"));
    }
    let text = std::str::from_utf8(hex_part).map_err(|_err| bad_request("invalid chunk size"))?;
    let size = usize::from_str_radix(text, 16).map_err(|_err| bad_request("invalid chunk size"))?;
    if hex_end < line.len() {
        validate_chunk_extensions(&line[hex_end..])?;
    }
    Ok(size)
}

fn validate_chunk_extensions(bytes: &[u8]) -> Result<(), DomainError> {
    let mut index = 0_usize;
    loop {
        while index < bytes.len() && matches!(bytes[index], b' ' | b'\t') {
            index += 1;
        }
        if index == bytes.len() {
            return Ok(());
        }
        if bytes[index] != b';' {
            return Err(bad_request("invalid chunk extension"));
        }
        index += 1;
        while index < bytes.len() && matches!(bytes[index], b' ' | b'\t') {
            index += 1;
        }
        let name_start = index;
        while index < bytes.len() && is_tchar(bytes[index]) {
            index += 1;
        }
        if index == name_start {
            return Err(bad_request("invalid chunk extension"));
        }
        while index < bytes.len() && matches!(bytes[index], b' ' | b'\t') {
            index += 1;
        }
        if index < bytes.len() && bytes[index] == b'=' {
            index += 1;
            while index < bytes.len() && matches!(bytes[index], b' ' | b'\t') {
                index += 1;
            }
            if index < bytes.len() && bytes[index] == b'"' {
                index += 1;
                let mut closed = false;
                while index < bytes.len() {
                    match bytes[index] {
                        b'"' => {
                            index += 1;
                            closed = true;
                            break;
                        }
                        b'\\' => {
                            index += 1;
                            if index >= bytes.len() || !is_quoted_pair_byte(bytes[index]) {
                                return Err(bad_request("invalid chunk extension"));
                            }
                            index += 1;
                        }
                        byte if is_qdtext(byte) => index += 1,
                        _ => return Err(bad_request("invalid chunk extension")),
                    }
                }
                if !closed {
                    return Err(bad_request("invalid chunk extension"));
                }
            } else {
                let value_start = index;
                while index < bytes.len() && is_tchar(bytes[index]) {
                    index += 1;
                }
                if index == value_start {
                    return Err(bad_request("invalid chunk extension"));
                }
            }
        }
        while index < bytes.len() && matches!(bytes[index], b' ' | b'\t') {
            index += 1;
        }
        if index < bytes.len() && bytes[index] != b';' {
            return Err(bad_request("invalid chunk extension"));
        }
    }
}

fn is_qdtext(byte: u8) -> bool {
    byte == b'\t' || byte == b' ' || byte == 0x21 || (0x23..=0x5b).contains(&byte) || (0x5d..=0x7e).contains(&byte) || byte >= 0x80
}

fn is_quoted_pair_byte(byte: u8) -> bool {
    byte == b'\t' || byte == b' ' || (0x21..=0x7e).contains(&byte) || byte >= 0x80
}

/// Decodes a `Transfer-Encoding: chunked` body from `buffer` and `stream`.
///
/// Leaves any pipelined subsequent request bytes untouched in `buffer`.
///
/// # Errors
///
/// Returns [`DomainError`] (`PayloadTooLarge` `413`, `RequestTimeout` `408`, or `400`).
#[cfg(test)]
pub(crate) async fn decode_chunked_body<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
    buffer: &mut HttpKeepAliveBuffer,
    max_body: usize,
    body_budget: Duration,
) -> Result<Vec<u8>, DomainError> {
    decode_chunked_body_with_limits(stream, buffer, max_body, body_budget, &crate::server_config::HttpLimits::default()).await
}

/// Chunked decoder under explicit [`crate::server_config::HttpLimits`].
pub(crate) async fn decode_chunked_body_with_limits<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
    buffer: &mut HttpKeepAliveBuffer,
    max_body: usize,
    body_budget: Duration,
    limits: &crate::server_config::HttpLimits,
) -> Result<Vec<u8>, DomainError> {
    tokio::time::timeout(body_budget, async {
        let mut out = Vec::new();
        loop {
            let size_len = ensure_crlf_line(stream, buffer, limits.max_chunk_size_line_bytes, LineLimit::BadRequest).await?;
            let chunk_len = parse_chunk_size(&buffer.raw_buf()[..size_len])?;
            buffer.drain_raw(size_len + 2);
            if chunk_len == 0 {
                let mut trailer_bytes = 0_usize;
                let mut trailer_lines = 0_usize;
                loop {
                    let trailer_len = ensure_crlf_line(stream, buffer, limits.max_header_bytes, LineLimit::HeadersTooLarge).await?;
                    if trailer_len == 0 {
                        buffer.drain_raw(trailer_len + 2);
                        return Ok(out);
                    }
                    let trailer = std::str::from_utf8(&buffer.raw_buf()[..trailer_len])
                        .map_err(|_err| bad_request("invalid trailer header"))?;
                    let (key, _value) = validate_header_line_borrowed(trailer)?;
                    let forbidden = matches!(
                        key.as_ref(),
                        "content-length"
                            | "transfer-encoding"
                            | "host"
                            | "connection"
                            | "upgrade"
                            | "trailer"
                            | "content-encoding"
                            | "content-type"
                            | "content-range"
                            | "content-disposition"
                            | "authorization"
                            | "proxy-authorization"
                            | "set-cookie"
                            | "range"
                            | "if-match"
                            | "if-none-match"
                            | "if-modified-since"
                            | "if-unmodified-since"
                            | "if-range"
                    );
                    buffer.drain_raw(trailer_len + 2);
                    trailer_lines += 1;
                    if trailer_lines > limits.max_trailers {
                        return Err(headers_too_large("too many trailer headers"));
                    }
                    trailer_bytes = trailer_bytes.saturating_add(trailer_len + 2);
                    if trailer_bytes > limits.max_header_bytes {
                        return Err(headers_too_large("chunk trailers too large"));
                    }
                    if forbidden {
                        return Err(bad_request("forbidden trailer field"));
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
    use super::{decode_chunked_body, decode_chunked_body_with_limits, parse_chunk_size};
    use crate::pipeline::HttpKeepAliveBuffer;
    use orion_contracts::ErrorKind;
    use std::time::Duration;
    use tokio::io::AsyncWriteExt as _;

    #[test]
    fn chunk_size_parses_hex_with_optional_extension_and_rejects_junk() {
        assert_eq!(parse_chunk_size(b"1a").expect("hex"), 26, "1a hex = 26");
        assert_eq!(parse_chunk_size(b"1A").expect("upper hex"), 26, "upper-case hex accepted");
        assert_eq!(parse_chunk_size(b"10;ext=1").expect("extension accepted"), 16, "chunk extension parsed");
        assert_eq!(parse_chunk_size(b"5 ; e=\"a\\\"b\"").expect("quoted extension"), 5, "quoted-pair accepted");
        for bad in [
            &b""[..],
            b"zz",
            b"-1",
            b"1g",
            b";x",
            b"+1",
            b" 2 ",
            b"1 2",
            b"1;",
            b"1;x=\"unterminated",
            b"1;x=\x01",
        ] {
            let err = parse_chunk_size(bad).expect_err("junk rejected");
            assert_eq!(err.kind(), ErrorKind::BadRequest, "invalid chunk size is a bad request: {bad:?}");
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

    #[test]
    fn chunked_lines_accept_htab_like_the_rest_of_the_parser() {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime");
        runtime.block_on(async {
            let (mut client, mut server) = tokio::io::duplex(4_096);
            client.write_all(b"5\t;ext=1\r\nhello\r\n0\r\nx-t:\t1\r\n\r\n").await.expect("write tabbed chunked");
            drop(client);
            let mut buffer = HttpKeepAliveBuffer::new();
            let body = decode_chunked_body(&mut server, &mut buffer, 1_024, Duration::from_secs(2)).await.expect("htab lines decode");
            assert_eq!(body, b"hello", "payload intact with tabbed framing");
        });
    }

    #[test]
    fn chunked_body_rejects_forbidden_and_oversized_trailers() {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime");
        runtime.block_on(async {
            for raw in [
                &b"0\r\ncontent-length: 5\r\n\r\n"[..],
                &b"0\r\nhost: evil\r\n\r\n"[..],
                &b"0\r\ntransfer-encoding: chunked\r\n\r\n"[..],
                &b"0\r\nconnection: close\r\n\r\n"[..],
                &b"0\r\nupgrade: websocket\r\n\r\n"[..],
                &b"0\r\ntrailer: x\r\n\r\n"[..],
                &b"0\r\ncontent-type: text/plain\r\n\r\n"[..],
                &b"0\r\nauthorization: Bearer x\r\n\r\n"[..],
            ] {
                let (mut client, mut server) = tokio::io::duplex(4_096);
                client.write_all(raw).await.expect("write trailers");
                drop(client);
                let mut buffer = HttpKeepAliveBuffer::new();
                let err = decode_chunked_body(&mut server, &mut buffer, 1_024, Duration::from_secs(2))
                    .await
                    .expect_err("forbidden trailer rejected");
                assert_eq!(err.kind(), ErrorKind::BadRequest, "trailer rejected: {raw:?}");
            }
            let mut many = String::from("0\r\n");
            for idx in 0..33 {
                use std::fmt::Write as _;
                let _ = write!(many, "x-t{idx}: 1\r\n");
            }
            many.push_str("\r\n");
            let (mut client, mut server) = tokio::io::duplex(8_192);
            client.write_all(many.as_bytes()).await.expect("write many trailers");
            drop(client);
            let mut buffer = HttpKeepAliveBuffer::new();
            let err = decode_chunked_body(&mut server, &mut buffer, 1_024, Duration::from_secs(2))
                .await
                .expect_err("too many trailers rejected");
            assert_eq!(err.kind(), ErrorKind::HeadersTooLarge, "trailer count overflow is 431");

            let long_line = format!("0\r\ntrailer: {}\r\n\r\n", "a".repeat(9_000));
            let (mut client, mut server) = tokio::io::duplex(16_384);
            client.write_all(long_line.as_bytes()).await.expect("write long trailer");
            drop(client);
            let mut buffer = HttpKeepAliveBuffer::new();
            let err = decode_chunked_body(&mut server, &mut buffer, 1_024, Duration::from_secs(2))
                .await
                .expect_err("long trailer rejected");
            assert_eq!(err.kind(), ErrorKind::HeadersTooLarge, "long trailer line is 431");
        });
    }

    #[test]
    fn chunked_limits_are_caller_supplied() {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime");
        runtime.block_on(async {
            // Zero trailers allowed: a single trailer line is rejected.
            let (mut client, mut server) = tokio::io::duplex(4_096);
            client.write_all(b"5\r\nhello\r\n0\r\nx-t: 1\r\n\r\n").await.expect("write chunked");
            let mut buffer = HttpKeepAliveBuffer::new();
            let limits = crate::server_config::HttpLimits::default().with_max_trailers(0);
            assert!(decode_chunked_body_with_limits(&mut server, &mut buffer, 1_024, Duration::from_secs(2), &limits).await.is_err(), "trailer over caller cap rejected");
            // Tiny chunk-size line cap rejects a long size line.
            let (mut client2, mut server2) = tokio::io::duplex(4_096);
            client2.write_all(b"5;ext=1\r\nhello\r\n0\r\n\r\n").await.expect("write chunked 2");
            let mut buffer2 = HttpKeepAliveBuffer::new();
            let limits2 = crate::server_config::HttpLimits::default().with_max_chunk_size_line_bytes(4);
            assert!(decode_chunked_body_with_limits(&mut server2, &mut buffer2, 1_024, Duration::from_secs(2), &limits2).await.is_err(), "size line over caller cap rejected");
        });
    }

}
