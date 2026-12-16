//! Bounded socket I/O helpers enforcing `ServerTimeouts` on HTTP/1.1 paths.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::IoSlice;
use std::time::Duration;

use orion_contracts::{DomainError, ErrorKind};
use orion_security::HeaderSanitize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::http_dispatch::internal;
use crate::http_server::{HttpRequest, MAX_BODY_BYTES, MAX_HEADER_BYTES, reason_phrase};
use crate::http_util::bad_request;
use crate::http_version::TransportSecurity;
use crate::pipeline::HttpKeepAliveBuffer;
use crate::server_config::ServerTimeouts;

/// Socket disposition after writing an HTTP/1.1 response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConnectionDisposition {
    /// Keep the socket open for subsequent requests.
    KeepAlive,
    /// Emit `connection: close` and half-close the write stream.
    Close,
}

/// Request position on a persistent HTTP/1.1 socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RequestSlot {
    /// First request on the accepted socket (`read_header_ms` idle budget).
    Initial,
    /// Subsequent keep-alive request (`idle_keepalive_ms` idle budget).
    Subsequent,
}

/// Outcome of reading the next request from a persistent socket buffer.
#[derive(Debug)]
pub(crate) enum ReadRequestOutcome {
    /// Parsed request head and bounded body.
    Request(HttpRequest),
    /// Clean EOF or idle keep-alive expiration on a subsequent request slot.
    Eof,
}

/// Reads at least one chunk into `buffer.raw_buf_mut()`, returning `0` on EOF.
pub(crate) async fn read_into_buffer<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
    buffer: &mut HttpKeepAliveBuffer,
) -> Result<usize, DomainError> {
    let mut chunk = [0_u8; 2_048];
    let read = stream.read(&mut chunk).await.map_err(|_err| bad_request("read failed"))?;
    if read > 0 {
        buffer.raw_buf_mut().extend_from_slice(&chunk[..read]);
    }
    Ok(read)
}

async fn wait_first_byte_or_eof<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
    buffer: &mut HttpKeepAliveBuffer,
    timeouts: ServerTimeouts,
    slot: RequestSlot,
) -> Result<bool, DomainError> {
    if !buffer.raw_buf().is_empty() {
        return Ok(true);
    }
    let budget_ms = match slot {
        RequestSlot::Initial => timeouts.read_header_ms.max(1),
        RequestSlot::Subsequent => timeouts.idle_keepalive_ms.max(1),
    };
    let read_res = tokio::time::timeout(
        Duration::from_millis(budget_ms),
        read_into_buffer(stream, buffer),
    )
    .await;
    match read_res {
        Ok(Ok(0)) => match slot {
            RequestSlot::Initial => Err(bad_request("empty request")),
            RequestSlot::Subsequent => Ok(false),
        },
        Ok(Ok(_)) => Ok(true),
        Ok(Err(err)) => Err(err),
        Err(_elapsed) => match slot {
            RequestSlot::Initial => Err(DomainError::new(
                ErrorKind::RequestTimeout,
                "HTTP_READ_HEADER_TIMEOUT",
                "request header read timed out",
            )),
            RequestSlot::Subsequent => Ok(false),
        },
    }
}

async fn read_header_end<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
    buffer: &mut HttpKeepAliveBuffer,
    head_budget: Duration,
) -> Result<usize, DomainError> {
    tokio::time::timeout(head_budget, async {
        loop {
            if let Some(pos) = buffer.raw_buf().windows(4).position(|w| w == b"\r\n\r\n") {
                if pos + 4 > MAX_HEADER_BYTES {
                    return Err(bad_request("header block too large"));
                }
                break Ok(pos + 4);
            }
            if buffer.raw_buf().len() > MAX_HEADER_BYTES {
                return Err(bad_request("header block too large"));
            }
            if read_into_buffer(stream, buffer).await? == 0 {
                return Err(bad_request("incomplete request"));
            }
        }
    })
    .await
    .map_err(|_elapsed| {
        DomainError::new(
            ErrorKind::RequestTimeout,
            "HTTP_READ_HEADER_TIMEOUT",
            "request header read timed out",
        )
    })?
}

async fn read_fixed_body<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
    buffer: &mut HttpKeepAliveBuffer,
    body_len: usize,
    body_budget: Duration,
) -> Result<Vec<u8>, DomainError> {
    tokio::time::timeout(body_budget, async {
        while buffer.raw_buf().len() < body_len {
            if read_into_buffer(stream, buffer).await? == 0 {
                break;
            }
        }
        Ok::<(), DomainError>(())
    })
    .await
    .map_err(|_elapsed| {
        DomainError::new(
            ErrorKind::RequestTimeout,
            "HTTP_READ_BODY_TIMEOUT",
            "request body read timed out",
        )
    })??;
    let available = body_len.min(buffer.raw_buf().len());
    let body = buffer.raw_buf()[..available].to_vec();
    buffer.drain_raw(available);
    Ok(body)
}

/// Parses the next HTTP/1.1 request from a reusable socket buffer.
///
/// # Errors
///
/// Returns [`DomainError`] (`RequestTimeout` `408`, `PayloadTooLarge` `413`, or `400`).
pub(crate) async fn read_request_buffered<S, F>(
    stream: &mut S,
    buffer: &mut HttpKeepAliveBuffer,
    max_body_for: F,
    timeouts: ServerTimeouts,
    slot: RequestSlot,
) -> Result<ReadRequestOutcome, DomainError>
where
    S: tokio::io::AsyncRead + Unpin,
    F: FnOnce(&str) -> usize,
{
    buffer.reserve_raw_capacity(2_048);
    if !wait_first_byte_or_eof(stream, buffer, timeouts, slot).await? {
        return Ok(ReadRequestOutcome::Eof);
    }
    let head_budget = Duration::from_millis(timeouts.read_header_ms.max(1));
    let head_end = read_header_end(stream, buffer, head_budget).await?;
    let head = std::str::from_utf8(&buffer.raw_buf()[..head_end])
        .map_err(|_err| bad_request("invalid head"))?
        .to_owned();
    buffer.drain_raw(head_end);
    let (method, path, mut headers) = parse_head_lines(&head)?;
    let max_body = max_body_for(&path);
    let has_te = headers.contains_key("transfer-encoding");
    let has_cl = headers.contains_key("content-length");
    if has_te && has_cl {
        return Err(DomainError::new(
            ErrorKind::InvalidInput,
            "HTTP_SMUGGLING_CONFLICT",
            "conflicting transfer-encoding and content-length headers",
        ));
    }
    let body_budget = Duration::from_millis(timeouts.read_body_ms.max(1));
    let body = if let Some(te) = headers.get("transfer-encoding") {
        let codings: Vec<String> = te
            .split(',')
            .map(|c| c.trim().to_ascii_lowercase())
            .filter(|c| !c.is_empty())
            .collect();
        if codings.as_slice() != ["chunked"] {
            return Err(bad_request("unsupported transfer-encoding"));
        }
        crate::http_chunked::decode_chunked_body(stream, buffer, max_body, body_budget).await?
    } else {
        let body_len = headers
            .get("content-length")
            .map(|value| value.parse::<usize>().map_err(|_err| bad_request("invalid length")))
            .transpose()?
            .unwrap_or(0);
        if body_len > max_body {
            return Err(DomainError::new(
                ErrorKind::PayloadTooLarge,
                "HTTP_BODY_TOO_LARGE",
                "request body exceeds maximum size",
            ));
        }
        read_fixed_body(stream, buffer, body_len, body_budget).await?
    };
    let body = crate::http_gunzip::decode_gzip_if_needed(&mut headers, body, max_body)?;
    Ok(ReadRequestOutcome::Request(HttpRequest {
        method,
        path,
        headers,
        body,
        is_http2: false,
    }))
}

fn parse_head_lines(head: &str) -> Result<(String, String, BTreeMap<String, String>), DomainError> {
    let mut lines = head.split("\r\n");
    let request_line = lines.next().ok_or_else(|| bad_request("missing request line"))?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().ok_or_else(|| bad_request("missing method"))?;
    let path = parts.next().ok_or_else(|| bad_request("missing path"))?;
    let version = parts.next().unwrap_or("HTTP/1.1");
    if version != "HTTP/1.1" {
        return Err(bad_request("unsupported version"));
    }
    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line.split_once(':').ok_or_else(|| bad_request("invalid header"))?;
        let trimmed_name = name.trim();
        if trimmed_name.is_empty() || trimmed_name.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(bad_request("invalid header"));
        }
        let key = trimmed_name.to_ascii_lowercase();
        let val = value.trim();
        match headers.get_mut(&key) {
            Some(existing) if key == "content-length" => {
                if existing != val {
                    return Err(bad_request("conflicting content-length"));
                }
            }
            Some(existing) if key == "cookie" => {
                existing.push_str("; ");
                existing.push_str(val);
            }
            Some(existing) => {
                existing.push_str(", ");
                existing.push_str(val);
            }
            None => {
                headers.insert(key, val.to_owned());
            }
        }
    }
    Ok((method.to_ascii_uppercase(), path.to_owned(), headers))
}

/// Maximum bytes written in a single `write_chunk_ms` budget window.
pub(crate) const WRITE_CHUNK_SIZE: usize = 16 * 1024;

pub(crate) const fn status_forbids_body(status: u16) -> bool {
    status == 204 || status == 304 || (status >= 100 && status < 200)
}

/// Formats an HTTP/1.1 response head (`Some(len)` -> `content-length`, `None` -> `transfer-encoding: chunked`).
pub(crate) fn format_response_head(
    status: u16,
    content_len: Option<usize>,
    extra: &BTreeMap<String, String>,
    security: TransportSecurity,
    disposition: ConnectionDisposition,
) -> String {
    let reason = reason_phrase(status);
    let conn_val = match disposition {
        ConnectionDisposition::KeepAlive => "keep-alive",
        ConnectionDisposition::Close => "close",
    };
    let mut head = if status_forbids_body(status) {
        format!("HTTP/1.1 {status} {reason}\r\nconnection: {conn_val}\r\n")
    } else {
        let content_type = extra
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
            .map_or_else(
                || String::from("application/json"),
                |(_, value)| HeaderSanitize::sanitize_component(value),
            );
        let content_type = if content_type.is_empty() {
            String::from("application/json")
        } else {
            content_type
        };
        let framing = match content_len {
            Some(len) => format!("content-length: {len}"),
            None => String::from("transfer-encoding: chunked"),
        };
        format!(
            "HTTP/1.1 {status} {reason}\r\ncontent-type: {content_type}\r\n{framing}\r\nconnection: {conn_val}\r\n"
        )
    };
    let defaults = orion_security::SecurityHeadersPolicy {
        hsts_max_age_secs: matches!(security, TransportSecurity::Tls).then_some(31_536_000),
        ..orion_security::SecurityHeadersPolicy::default()
    };
    for (sec_name, sec_value) in defaults.render_headers() {
        if extra.keys().any(|name| name.eq_ignore_ascii_case(&sec_name)) {
            continue;
        }
        let _ = write!(
            head,
            "{}: {}\r\n",
            sec_name.to_ascii_lowercase(),
            HeaderSanitize::sanitize_component(&sec_value)
        );
    }
    for (name, value) in extra {
        if name.eq_ignore_ascii_case("content-type")
            || name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("transfer-encoding")
            || name.eq_ignore_ascii_case("connection")
        {
            continue;
        }
        let safe_name = HeaderSanitize::sanitize_component(name);
        if safe_name.eq_ignore_ascii_case("set-cookie") {
            for cookie in value.split('\n').filter(|part| !part.is_empty()) {
                let safe_cookie = HeaderSanitize::sanitize_component(cookie);
                if !safe_cookie.is_empty() {
                    let _ = write!(head, "set-cookie: {safe_cookie}\r\n");
                }
            }
            continue;
        }
        let safe_value = HeaderSanitize::sanitize_component(value);
        let _ = write!(head, "{safe_name}: {safe_value}\r\n");
    }
    head.push_str("\r\n");
    head
}

/// Writes an HTTP/1.1 response enforcing `timeouts.write_chunk_ms` per chunk and socket disposition.
///
/// # Errors
///
/// Returns [`DomainError`] when writing, flushing, or shutting down fails or times out.
pub(crate) async fn write_response_with_disposition<S: tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    status: u16,
    body: &[u8],
    extra: &BTreeMap<String, String>,
    security: TransportSecurity,
    timeouts: ServerTimeouts,
    disposition: ConnectionDisposition,
) -> Result<(), DomainError> {
    let effective_body = if status_forbids_body(status) { &[][..] } else { body };
    let content_len = if effective_body.is_empty() {
        extra
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
            .and_then(|(_, val)| val.trim().parse::<usize>().ok())
            .unwrap_or(0)
    } else {
        effective_body.len()
    };
    let head = format_response_head(status, Some(content_len), extra, security, disposition);
    let write_budget = Duration::from_millis(timeouts.write_chunk_ms.max(1));
    if head.len() + effective_body.len() <= WRITE_CHUNK_SIZE {
        let mut owned_slices = [IoSlice::new(head.as_bytes()), IoSlice::new(effective_body)];
        let mut slices: &mut [IoSlice<'_>] = &mut owned_slices;
        let total = head.len() + effective_body.len();
        let mut written = 0_usize;
        let write_all = async {
            while written < total {
                let n = stream.write_vectored(slices).await.map_err(|_err| internal("write failed"))?;
                if n == 0 || n > total - written {
                    return Err(internal("write failed"));
                }
                written += n;
                IoSlice::advance_slices(&mut slices, n);
            }
            Ok::<(), DomainError>(())
        };
        tokio::time::timeout(write_budget, write_all).await.map_err(|_elapsed| internal("write timeout"))??;
    } else {
        tokio::time::timeout(write_budget, stream.write_all(head.as_bytes()))
            .await
            .map_err(|_elapsed| internal("write timeout"))?
            .map_err(|_err| internal("write failed"))?;
        for chunk in effective_body.chunks(WRITE_CHUNK_SIZE) {
            tokio::time::timeout(write_budget, stream.write_all(chunk))
                .await
                .map_err(|_elapsed| internal("write timeout"))?
                .map_err(|_err| internal("write failed"))?;
        }
    }
    match disposition {
        ConnectionDisposition::KeepAlive => {
            tokio::time::timeout(write_budget, stream.flush())
                .await
                .map_err(|_elapsed| internal("flush timeout"))?
                .map_err(|_err| internal("flush failed"))?;
        }
        ConnectionDisposition::Close => {
            tokio::time::timeout(write_budget, stream.shutdown())
                .await
                .map_err(|_elapsed| internal("shutdown timeout"))?
                .map_err(|_err| internal("shutdown failed"))?;
        }
    }
    Ok(())
}

/// Writes an HTTP/1.1 response closing the socket after writing.
///
/// # Errors
///
/// Returns [`DomainError`] when writing or shutting down fails or times out.
pub(crate) async fn write_response_with_timeouts<S: tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    status: u16,
    body: &[u8],
    extra: &BTreeMap<String, String>,
    security: TransportSecurity,
    timeouts: ServerTimeouts,
) -> Result<(), DomainError> {
    write_response_with_disposition(
        stream,
        status,
        body,
        extra,
        security,
        timeouts,
        ConnectionDisposition::Close,
    )
    .await
}

/// Default cap adapter preserving existing `read_request` bounds.
pub(crate) async fn read_request_default<S, F>(
    stream: &mut S,
    max_body_for: F,
) -> Result<HttpRequest, DomainError>
where
    S: tokio::io::AsyncRead + Unpin,
    F: FnOnce(&str) -> usize,
{
    let _ = MAX_BODY_BYTES;
    read_request_with_timeouts(stream, max_body_for, ServerTimeouts::default()).await
}

/// Parses one HTTP/1.1 request using explicit header and body timeout bounds.
///
/// # Errors
///
/// Returns [`DomainError`] (`RequestTimeout` `408`) when reading headers or
/// body exceeds `timeouts`, or [`ErrorKind::PayloadTooLarge`] (`413`) on overflow.
pub(crate) async fn read_request_with_timeouts<S, F>(
    stream: &mut S,
    max_body_for: F,
    timeouts: ServerTimeouts,
) -> Result<HttpRequest, DomainError>
where
    S: tokio::io::AsyncRead + Unpin,
    F: FnOnce(&str) -> usize,
{
    let mut buffer = HttpKeepAliveBuffer::new();
    match read_request_buffered(
        stream,
        &mut buffer,
        max_body_for,
        timeouts,
        RequestSlot::Initial,
    )
    .await?
    {
        ReadRequestOutcome::Request(request) => Ok(request),
        ReadRequestOutcome::Eof => Err(bad_request("empty request")),
    }
}

#[cfg(test)]
#[path = "http_io_tests.rs"]
mod tests;
