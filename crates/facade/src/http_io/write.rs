//! HTTP/1.1 response head rendering and bounded socket writing.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::IoSlice;
use std::time::Duration;

use orion_contracts::DomainError;
use orion_security::HeaderSanitize;
use tokio::io::AsyncWriteExt;

use crate::http_dispatch::internal;
use crate::http_server::reason_phrase;
use crate::http_version::TransportSecurity;
use crate::server_config::{HeaderCasePolicy, ServerTimeouts};

use super::ConnectionDisposition;

/// Whether a response head is rendered as `HTTP/1.1` or `HTTP/1.0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResponseVersion {
    /// `HTTP/1.1` response line honouring the requested disposition.
    Http11,
    /// `HTTP/1.0` response line; always forces `connection: close`.
    Http10,
}

/// Maximum bytes written in a single `write_chunk_ms` budget window.
pub(crate) const WRITE_CHUNK_SIZE: usize = 16 * 1024;

/// Transport, disposition and rendering options for one response write.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ResponseWriteOptions {
    /// Transport security posture used to pick the default security headers.
    pub(crate) security: TransportSecurity,
    /// Per-chunk write, flush and shutdown budgets.
    pub(crate) timeouts: ServerTimeouts,
    /// Socket disposition after the response is written.
    pub(crate) disposition: ConnectionDisposition,
    /// Response-line version (HTTP/1.0 always forces `connection: close`).
    pub(crate) version: ResponseVersion,
    /// Header-name casing policy.
    pub(crate) header_case: HeaderCasePolicy,
}

impl ResponseWriteOptions {
    /// Builds lower-cased HTTP/1.1 options with the given security, timeout and disposition settings.
    pub(crate) const fn http11(
        security: TransportSecurity,
        timeouts: ServerTimeouts,
        disposition: ConnectionDisposition,
    ) -> Self {
        Self {
            security,
            timeouts,
            disposition,
            version: ResponseVersion::Http11,
            header_case: HeaderCasePolicy::Lowercase,
        }
    }
}

pub(crate) const fn status_forbids_body(status: u16) -> bool {
    status == 204 || status == 304 || (status >= 100 && status < 200)
}

const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/// Formats Unix seconds as an RFC 7231 IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`).
pub(crate) fn format_http_date(epoch_secs: u64) -> String {
    let days = epoch_secs / 86_400;
    let secs_of_day = epoch_secs % 86_400;
    let weekday = WEEKDAYS[usize::try_from((days + 4) % 7).unwrap_or(0)];
    // Civil date from days since 1970-01-01 (proleptic Gregorian).
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year + 1 } else { year };
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;
    format!(
        "{weekday}, {day:02} {} {year:04} {hour:02}:{minute:02}:{second:02} GMT",
        MONTHS[usize::try_from(month - 1).unwrap_or(0)]
    )
}

/// Returns the current RFC 7231 date, cached for one wall-clock second.
pub(crate) fn cached_http_date() -> String {
    use std::sync::{Mutex, OnceLock};
    use std::time::{SystemTime, UNIX_EPOCH};
    static CACHE: OnceLock<Mutex<(u64, String)>> = OnceLock::new();
    let epoch_secs = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_secs());
    let cache = CACHE.get_or_init(|| Mutex::new((u64::MAX, String::new())));
    let mut guard = cache.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if guard.0 != epoch_secs {
        *guard = (epoch_secs, format_http_date(epoch_secs));
    }
    guard.1.clone()
}

/// Returns the pre-validated, pre-rendered security header block for a transport posture.
///
/// The default policy is immutable configuration: it is sanitised and lower-cased
/// once and cached, never rebuilt per response.
fn default_security_headers(security: TransportSecurity) -> &'static [(&'static str, &'static str)] {
    use std::sync::OnceLock;
    static PLAIN: OnceLock<Vec<(&'static str, &'static str)>> = OnceLock::new();
    static TLS: OnceLock<Vec<(&'static str, &'static str)>> = OnceLock::new();
    let slot = match security {
        TransportSecurity::Plain => &PLAIN,
        TransportSecurity::Tls => &TLS,
    };
    slot.get_or_init(|| {
        let policy = orion_security::SecurityHeadersPolicy {
            hsts_max_age_secs: matches!(security, TransportSecurity::Tls).then_some(31_536_000),
            ..orion_security::SecurityHeadersPolicy::default()
        };
        policy
            .render_headers()
            .into_iter()
            .map(|(name, value)| {
                let name: &'static str = Box::leak(name.to_ascii_lowercase().into_boxed_str());
                let value: &'static str = Box::leak(HeaderSanitize::sanitize_component(&value).into_boxed_str());
                (name, value)
            })
            .collect()
    })
}

/// Formats an HTTP/1.1 response head (`Some(len)` -> `content-length`, `None` -> `transfer-encoding: chunked`).
pub(crate) fn format_response_head(
    status: u16,
    content_len: Option<usize>,
    extra: &BTreeMap<String, String>,
    security: TransportSecurity,
    disposition: ConnectionDisposition,
) -> String {
    format_response_head_styled(
        status,
        content_len,
        extra,
        security,
        disposition,
        ResponseVersion::Http11,
        HeaderCasePolicy::Lowercase,
    )
}

/// Formats a response head with explicit version and header-casing policy.
pub(crate) fn format_response_head_styled(
    status: u16,
    content_len: Option<usize>,
    extra: &BTreeMap<String, String>,
    security: TransportSecurity,
    disposition: ConnectionDisposition,
    version: ResponseVersion,
    header_case: HeaderCasePolicy,
) -> String {
    let head = format_response_head_for(status, content_len, extra, security, disposition, version);
    if matches!(header_case, HeaderCasePolicy::Lowercase) {
        return head;
    }
    // Rebuild preserving the exact trailing CRLFCRLF: only header names change case.
    let (body, tail) = head.split_once("\r\n\r\n").map_or((head.as_str(), ""), |(b, t)| (b, t));
    let mut out = String::with_capacity(head.len() + 32);
    let mut first = true;
    for line in body.split("\r\n") {
        if !first {
            out.push_str("\r\n");
        }
        first = false;
        if line.starts_with("HTTP/") {
            out.push_str(line);
        } else if let Some((name, value)) = line.split_once(':') {
            out.push_str(&title_case_header(name));
            out.push(':');
            out.push_str(value);
        } else {
            out.push_str(line);
        }
    }
    out.push_str("\r\n\r\n");
    out.push_str(tail);
    out
}

fn title_case_header(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut upper_next = true;
    for ch in name.chars() {
        if ch == '-' {
            out.push(ch);
            upper_next = true;
        } else if upper_next {
            out.extend(ch.to_uppercase());
            upper_next = false;
        } else {
            out.push(ch);
        }
    }
    out
}

/// Formats a response head with the requested version; `HTTP/1.0` forces `connection: close`.
pub(crate) fn format_response_head_for(
    status: u16,
    content_len: Option<usize>,
    extra: &BTreeMap<String, String>,
    security: TransportSecurity,
    disposition: ConnectionDisposition,
    version: ResponseVersion,
) -> String {
    let reason = reason_phrase(status);
    let version = match version {
        ResponseVersion::Http11 => "HTTP/1.1",
        ResponseVersion::Http10 => "HTTP/1.0",
    };
    let conn_val = match (version, disposition) {
        ("HTTP/1.1", ConnectionDisposition::KeepAlive) => "keep-alive",
        _ => "close",
    };
    let mut head = String::with_capacity(256);
    let _ = write!(head, "{version} {status} {reason}\r\n");
    if !status_forbids_body(status) {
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
        let _ = write!(head, "content-type: {content_type}\r\n");
        match content_len {
            Some(len) => {
                let _ = write!(head, "content-length: {len}\r\n");
            }
            None => head.push_str("transfer-encoding: chunked\r\n"),
        }
    }
    let _ = write!(head, "connection: {conn_val}\r\n");
    let defaults = default_security_headers(security);
    for (sec_name, sec_value) in defaults {
        if extra.keys().any(|name| name.eq_ignore_ascii_case(sec_name)) {
            continue;
        }
        head.push_str(sec_name);
        head.push_str(": ");
        head.push_str(sec_value);
        head.push_str("\r\n");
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
    if !extra.keys().any(|name| name.eq_ignore_ascii_case("date")) {
        head.push_str("date: ");
        head.push_str(&cached_http_date());
        head.push_str("\r\n");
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
    let options = ResponseWriteOptions::http11(security, timeouts, disposition);
    write_response_with_version(stream, status, body, extra, options).await
}

/// Writes a response head with the requested version and casing (an `HTTP/1.0`
/// response always closes the connection).
///
/// # Errors
///
/// Returns [`DomainError`] when writing, flushing, or shutting down fails or times out.
pub(crate) async fn write_response_with_version<S: tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    status: u16,
    body: &[u8],
    extra: &BTreeMap<String, String>,
    options: ResponseWriteOptions,
) -> Result<(), DomainError> {
    let ResponseWriteOptions { security, timeouts, disposition, version, header_case } = options;
    let disposition = match version {
        ResponseVersion::Http11 => disposition,
        ResponseVersion::Http10 => ConnectionDisposition::Close,
    };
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
    let head = format_response_head_styled(status, Some(content_len), extra, security, disposition, version, header_case);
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
