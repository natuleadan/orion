//! Bounded socket I/O helpers enforcing `ServerTimeouts` on HTTP/1.1 paths.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::time::Duration;

use orion_contracts::{DomainError, ErrorKind};
use orion_security::HeaderSanitize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::http_dispatch::internal;
use crate::http_server::{HttpRequest, MAX_BODY_BYTES, MAX_HEADER_BYTES, reason_phrase};
use crate::http_util::bad_request;
use crate::http_version::TransportSecurity;
use crate::server_config::ServerTimeouts;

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
    let mut buffer = Vec::with_capacity(1024);
    let head_budget = Duration::from_millis(timeouts.read_header_ms.max(1));
    let head_end = tokio::time::timeout(head_budget, async {
        loop {
            let mut chunk = [0_u8; 1024];
            let read = stream.read(&mut chunk).await.map_err(|_err| bad_request("read failed"))?;
            if read == 0 {
                return Err(bad_request("empty request"));
            }
            buffer.extend_from_slice(&chunk[..read]);
            if buffer.len() > MAX_HEADER_BYTES {
                return Err(bad_request("header block too large"));
            }
            if let Some(pos) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
                break Ok(pos + 4);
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
    })??;
    let head =
        std::str::from_utf8(&buffer[..head_end]).map_err(|_err| bad_request("invalid head"))?;
    let (method, path, headers) = parse_head_lines(head)?;
    let max_body = max_body_for(&path);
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
    let mut body = buffer[head_end..].to_vec();
    let body_budget = Duration::from_millis(timeouts.read_body_ms.max(1));
    tokio::time::timeout(body_budget, async {
        while body.len() < body_len {
            let mut chunk = [0_u8; 1024];
            let read = stream.read(&mut chunk).await.map_err(|_err| bad_request("read failed"))?;
            if read == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..read]);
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
    body.truncate(body_len);
    Ok(HttpRequest {
        method,
        path,
        headers,
        body,
        is_http2: false,
    })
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

/// Writes an HTTP/1.1 response enforcing `timeouts.write_chunk_ms` per write stage.
///
/// # Errors
///
/// Returns [`DomainError`] when writing or shutting down the stream fails or times out.
pub(crate) async fn write_response_with_timeouts<S: tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    status: u16,
    body: &[u8],
    extra: &BTreeMap<String, String>,
    security: TransportSecurity,
    timeouts: ServerTimeouts,
) -> Result<(), DomainError> {
    let reason = reason_phrase(status);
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
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\nconnection: close\r\n",
        body.len()
    );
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
        if name.eq_ignore_ascii_case("content-type") {
            continue;
        }
        let safe_name = HeaderSanitize::sanitize_component(name);
        let safe_value = HeaderSanitize::sanitize_component(value);
        let _ = write!(head, "{safe_name}: {safe_value}\r\n");
    }
    head.push_str("\r\n");
    let write_budget = Duration::from_millis(timeouts.write_chunk_ms.max(1));
    tokio::time::timeout(write_budget, stream.write_all(head.as_bytes()))
        .await
        .map_err(|_elapsed| internal("write timeout"))?
        .map_err(|_err| internal("write failed"))?;
    tokio::time::timeout(write_budget, stream.write_all(body))
        .await
        .map_err(|_elapsed| internal("write timeout"))?
        .map_err(|_err| internal("write failed"))?;
    tokio::time::timeout(write_budget, stream.shutdown())
        .await
        .map_err(|_elapsed| internal("shutdown timeout"))?
        .map_err(|_err| internal("shutdown failed"))?;
    Ok(())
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
