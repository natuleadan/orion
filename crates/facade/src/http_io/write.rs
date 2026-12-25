//! HTTP/1.1 response head rendering and bounded socket writing.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::time::Duration;

use orion_contracts::DomainError;
use orion_security::HeaderSanitize;
use tokio::io::AsyncWriteExt;

use crate::http_dispatch::internal;
use crate::http_server::reason_phrase;

use crate::http_date::with_cached_http_date;
use crate::http_version::TransportSecurity;
use crate::server_config::{HeaderCasePolicy, ServerTimeouts};

use super::ConnectionDisposition;
use super::write_case::title_case_header;
use super::write_small::write_small_response;
use super::write_sweep::{HeadFields, sweep_extra};

/// Whether a response head is rendered as `HTTP/1.1` or `HTTP/1.0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum ResponseVersion {
    /// `HTTP/1.1` response line honouring the requested disposition.
    #[default]
    Http11,
    /// `HTTP/1.0` response line; always forces `connection: close`.
    Http10,
}

/// Maximum bytes written in a single `write_chunk_ms` budget window.
pub(crate) const WRITE_CHUNK_SIZE: usize = 16 * 1024;

/// Whether a response writes its body bytes or only the representation headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResponseBodyMode {
    /// Write the response body normally.
    Normal,
    /// `HEAD` response: emit headers only, preserving the representation length.
    HeadOnly,
}

impl ResponseBodyMode {
    /// Selects [`Self::HeadOnly`] for `HEAD` requests and [`Self::Normal`] otherwise.
    pub(crate) fn for_method(method: &str) -> Self {
        if method.eq_ignore_ascii_case("HEAD") {
            Self::HeadOnly
        } else {
            Self::Normal
        }
    }
}

/// Whether the writer emits its default security headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum SecurityHeaderDefaults {
    /// Emit the default security headers.
    #[default]
    Enabled,
    /// Suppress the default security headers entirely.
    Suppressed,
}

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
    /// Body write mode (`HEAD` suppresses body bytes while keeping headers).
    pub(crate) body_mode: ResponseBodyMode,
    /// Suppress the default `Date` header.
    pub(crate) omit_date: bool,
    /// Suppress the default `Content-Type` for responses without one.
    pub(crate) omit_default_content_type: bool,
    /// Suppress the default security headers entirely.
    pub(crate) suppress_default_security_headers: SecurityHeaderDefaults,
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
            body_mode: ResponseBodyMode::Normal,
            omit_date: false,
            omit_default_content_type: false,
                    suppress_default_security_headers: SecurityHeaderDefaults::Enabled,
        }
    }

    /// Overrides the response body mode.
    pub(crate) const fn with_body_mode(mut self, body_mode: ResponseBodyMode) -> Self {
        self.body_mode = body_mode;
        self
    }
}

pub(crate) const fn status_forbids_body(status: u16) -> bool {
    status == 204 || status == 304 || (status >= 100 && status < 200)
}

/// Returns the pre-validated, pre-rendered security header block for a transport posture.
///
/// The default policy is immutable configuration: it is sanitised and lower-cased
/// once and cached, never rebuilt per response.
fn default_security_headers(security: TransportSecurity, defaults: SecurityHeaderDefaults) -> &'static [(&'static str, &'static str)] {
    use std::sync::OnceLock;
    static PLAIN: OnceLock<Vec<(&'static str, &'static str)>> = OnceLock::new();
    static TLS: OnceLock<Vec<(&'static str, &'static str)>> = OnceLock::new();
    if defaults == SecurityHeaderDefaults::Suppressed {
        return &[];
    }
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
#[cfg(test)]
pub(crate) fn format_response_head(
    status: u16, content_len: Option<usize>, extra: &BTreeMap<String, String>, security: TransportSecurity, disposition: ConnectionDisposition,
) -> String {
    format_response_head_styled(
        status,
        content_len,
        extra,
        security,
        disposition,
        ResponseVersion::Http11,
        HeaderCasePolicy::Lowercase,
        ResponseBodyMode::Normal,
        SecurityHeaderDefaults::Enabled,
    )
}

/// Formats a response head with explicit version and header-casing policy.
#[expect(clippy::too_many_arguments, reason = "head writer mirrors framing, casing and body mode")]
pub(crate) fn format_response_head_styled(
    status: u16,
    content_len: Option<usize>,
    extra: &BTreeMap<String, String>,
    security: TransportSecurity,
    disposition: ConnectionDisposition,
    version: ResponseVersion,
    header_case: HeaderCasePolicy,
    body_mode: ResponseBodyMode,
    security_defaults: SecurityHeaderDefaults,
) -> String {
    let mut out = String::new();
    format_response_head_styled_into(&mut out, status, content_len, extra, security, disposition, version, header_case, body_mode, security_defaults);
    out
}

/// Renders a styled head into a caller-owned scratch buffer, cleared at
/// entry so a retained buffer never bleeds bytes between responses.
#[expect(clippy::too_many_arguments, reason = "head writer mirrors framing, casing and body mode")]
pub(crate) fn format_response_head_styled_into(
    out: &mut String, status: u16, content_len: Option<usize>, extra: &BTreeMap<String, String>, security: TransportSecurity,
    disposition: ConnectionDisposition, version: ResponseVersion, header_case: HeaderCasePolicy, body_mode: ResponseBodyMode, security_defaults: SecurityHeaderDefaults,
) {
    out.clear();
    let defaults = default_security_headers(security, security_defaults);
    let fields = sweep_extra(extra, defaults);
    format_response_head_styled_with_fields(out, status, content_len, extra, &fields, security, disposition, version, header_case, body_mode, security_defaults);
}

/// Formats a styled head honoring an omit mask (bit0 `Date`, bit1 default `Content-Type`).
#[expect(clippy::too_many_arguments, reason = "head writer mirrors framing, casing, body mode and omit mask")]
pub(crate) fn format_response_head_styled_omitting(
    out: &mut String, status: u16, content_len: Option<usize>, extra: &BTreeMap<String, String>, security: TransportSecurity, disposition: ConnectionDisposition, version: ResponseVersion, header_case: HeaderCasePolicy, body_mode: ResponseBodyMode, omit_mask: u8, security_defaults: SecurityHeaderDefaults,
) {
    out.clear();
    let defaults = default_security_headers(security, security_defaults);
    let mut fields = sweep_extra(extra, defaults);
    fields.omit_mask = omit_mask;
    format_response_head_styled_with_fields(out, status, content_len, extra, &fields, security, disposition, version, header_case, body_mode, security_defaults);
}

/// Formats a styled head from pre-swept `extra` fields into `out`.
#[expect(clippy::too_many_arguments, reason = "head writer mirrors framing, casing and body mode")]
fn format_response_head_styled_with_fields(
    out: &mut String, status: u16, content_len: Option<usize>, extra: &BTreeMap<String, String>, fields: &HeadFields<'_>,
    security: TransportSecurity, disposition: ConnectionDisposition, version: ResponseVersion, header_case: HeaderCasePolicy, body_mode: ResponseBodyMode, security_defaults: SecurityHeaderDefaults,
) {
    if matches!(header_case, HeaderCasePolicy::Lowercase) {
        format_response_head_into(out, status, content_len, extra, fields, security, disposition, version, body_mode, security_defaults);
        return;
    }
    let mut head = String::with_capacity(256);
    format_response_head_into(&mut head, status, content_len, extra, fields, security, disposition, version, body_mode, security_defaults);
    // Rebuild preserving the exact trailing CRLFCRLF: only header names change case.
    let (body, tail) = head.split_once("\r\n\r\n").map_or((head.as_str(), ""), |(b, t)| (b, t));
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
}

/// Formats a response head with the requested version; `HTTP/1.0` forces `connection: close`.
#[cfg(test)]
pub(crate) fn format_response_head_for(
    status: u16, content_len: Option<usize>, extra: &BTreeMap<String, String>, security: TransportSecurity, disposition: ConnectionDisposition, version: ResponseVersion,
) -> String {
    format_response_head_for_mode(status, content_len, extra, security, disposition, version, ResponseBodyMode::Normal)
}

#[cfg(test)]
fn format_response_head_for_mode(
    status: u16, content_len: Option<usize>, extra: &BTreeMap<String, String>, security: TransportSecurity, disposition: ConnectionDisposition, version: ResponseVersion, body_mode: ResponseBodyMode,
) -> String {
    let defaults = default_security_headers(security, SecurityHeaderDefaults::Enabled);
    let fields = sweep_extra(extra, defaults);
    let mut head = String::with_capacity(256);
    format_response_head_into(&mut head, status, content_len, extra, &fields, security, disposition, version, body_mode, SecurityHeaderDefaults::Enabled);
    head
}

/// Renders a lowercase response head into `out` from pre-swept `extra` fields.
#[expect(clippy::too_many_arguments, reason = "head writer mirrors framing, casing and body mode")]
fn format_response_head_into(
    out: &mut String,
    status: u16,
    content_len: Option<usize>,
    extra: &BTreeMap<String, String>,
    fields: &HeadFields<'_>,
    security: TransportSecurity,
    disposition: ConnectionDisposition,
    version: ResponseVersion,
    body_mode: ResponseBodyMode,
    security_defaults: SecurityHeaderDefaults,
) {
    let reason = reason_phrase(status);
    let version = match version {
        ResponseVersion::Http11 => "HTTP/1.1",
        ResponseVersion::Http10 => "HTTP/1.0",
    };
    let conn_val = match (version, disposition) {
        ("HTTP/1.1", ConnectionDisposition::KeepAlive) => "keep-alive",
        _ => "close",
    };
    let head_only = matches!(body_mode, ResponseBodyMode::HeadOnly);
    let _ = write!(out, "{version} {status} {reason}\r\n");
    if !status_forbids_body(status) {
        let content_type: Option<std::borrow::Cow<'_, str>> = match fields.content_type {
            Some(value) => {
                let sanitized = HeaderSanitize::sanitize_component_cow(value);
                if sanitized.is_empty() && fields.omit_mask & 2 != 0 {
                    None
                } else if sanitized.is_empty() {
                    Some(std::borrow::Cow::Borrowed("application/json"))
                } else {
                    Some(sanitized)
                }
            }
            None if fields.omit_mask & 2 != 0 => None,
            None => Some(std::borrow::Cow::Borrowed("application/json")),
        };
        if let Some(content_type) = content_type {
            let _ = write!(out, "content-type: {content_type}\r\n");
        }
        match content_len {
            Some(len) => {
                let _ = write!(out, "content-length: {len}\r\n");
            }
            None if !head_only && version == "HTTP/1.1" => out.push_str("transfer-encoding: chunked\r\n"),
            None => {}
        }
    } else if status == 304
        && let Some(value) = fields.len304
    {
        let safe = HeaderSanitize::sanitize_component_cow(value);
        let trimmed = safe.trim();
        if !trimmed.is_empty() && trimmed.bytes().all(|byte| byte.is_ascii_digit()) {
            let _ = write!(out, "content-length: {trimmed}\r\n");
        }
    }
    let _ = write!(out, "connection: {conn_val}\r\n");
    let defaults = default_security_headers(security, security_defaults);
    for (index, (sec_name, sec_value)) in defaults.iter().enumerate() {
        let already_present = if fields.defaults_overflow {
            extra.keys().any(|name| name.eq_ignore_ascii_case(sec_name))
        } else {
            fields.defaults_mask & (1_u64 << index) != 0
        };
        if already_present {
            continue;
        }
        out.push_str(sec_name);
        out.push_str(": ");
        out.push_str(sec_value);
        out.push_str("\r\n");
    }
    for (name, value) in extra {
        if name.eq_ignore_ascii_case("content-type")
            || name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("transfer-encoding")
            || name.eq_ignore_ascii_case("connection")
        {
            continue;
        }
        let safe_name = HeaderSanitize::sanitize_component_cow(name);
        if safe_name.eq_ignore_ascii_case("set-cookie") {
            for cookie in value.split('\n').filter(|part| !part.is_empty()) {
                let safe_cookie = HeaderSanitize::sanitize_component_cow(cookie);
                if !safe_cookie.is_empty() {
                    let _ = write!(out, "set-cookie: {safe_cookie}\r\n");
                }
            }
            continue;
        }
        let safe_value = HeaderSanitize::sanitize_component_cow(value);
        let _ = write!(out, "{safe_name}: {safe_value}\r\n");
    }
    if !fields.date_present && fields.omit_mask & 1 == 0 {
        out.push_str("date: ");
        with_cached_http_date(|date| out.push_str(date));
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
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
    let mut scratch = String::new();
    write_response_with_version_scratch(stream, status, body, extra, options, &mut scratch).await
}

/// Writes a response head with the requested version and casing into
/// `scratch` (cleared per render), sharing one `extra` sweep between the
/// explicit-length resolution and the head rendering.
pub(crate) async fn write_response_with_version_scratch<S: tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    status: u16,
    body: &[u8],
    extra: &BTreeMap<String, String>,
    options: ResponseWriteOptions,
    scratch: &mut String,
) -> Result<(), DomainError> {
    let ResponseWriteOptions { security, timeouts, disposition, version, header_case, body_mode, omit_date, omit_default_content_type, suppress_default_security_headers } = options;
    let disposition = match version {
        ResponseVersion::Http11 => disposition,
        ResponseVersion::Http10 => ConnectionDisposition::Close,
    };
    let forbidden = status_forbids_body(status);
    let head_only = matches!(body_mode, ResponseBodyMode::HeadOnly);
    let effective_body = if forbidden || head_only { &[][..] } else { body };
    let defaults = default_security_headers(security, suppress_default_security_headers);
    let mut fields = sweep_extra(extra, defaults);
    fields.omit_mask = u8::from(omit_date) | (u8::from(omit_default_content_type) << 1);
    let explicit_len = fields.explicit_len;
    let content_len = if forbidden {
        explicit_len.unwrap_or(0)
    } else if head_only {
        if body.is_empty() {
            explicit_len.unwrap_or(0)
        } else {
            body.len()
        }
    } else if effective_body.is_empty() {
        explicit_len.unwrap_or(0)
    } else {
        effective_body.len()
    };
    scratch.clear();
    format_response_head_styled_with_fields(scratch, status, Some(content_len), extra, &fields, security, disposition, version, header_case, body_mode, suppress_default_security_headers);
    let write_budget = Duration::from_millis(timeouts.write_chunk_ms.max(1));
    if scratch.len() + effective_body.len() <= WRITE_CHUNK_SIZE {
        return write_small_response(stream, scratch.as_str(), effective_body, disposition, write_budget).await;
    }
    tokio::time::timeout(write_budget, stream.write_all(scratch.as_bytes()))
        .await
        .map_err(|_elapsed| internal("write timeout"))?
        .map_err(|_err| internal("write failed"))?;
    for chunk in effective_body.chunks(WRITE_CHUNK_SIZE) {
        tokio::time::timeout(write_budget, stream.write_all(chunk))
            .await
            .map_err(|_elapsed| internal("write timeout"))?
            .map_err(|_err| internal("write failed"))?;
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
