//! Request-head parsing, strict HTTP/1 validation and interim-continue helpers.

use std::borrow::Cow;
use std::collections::BTreeMap;

use orion_contracts::DomainError;

use crate::http_probe::host_is_valid;
use orion_mux::http_util::{bad_request, headers_too_large, is_tchar};
use crate::server_config::HttpVersionPolicy;

use super::write::ResponseVersion;

/// Byte-offset span for one validated header line inside a raw HTTP/1 head buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HeaderSpan {
    /// Start and end byte offsets of the header name slice inside the head buffer.
    pub(crate) name: (usize, usize),
    /// Start and end byte offsets of the trimmed header value slice inside the head buffer.
    pub(crate) value: (usize, usize),
}

/// Zero-allocation borrowed view over a validated HTTP/1 request head.
#[derive(Debug)]
pub(crate) struct BorrowedHead<'a> {
    raw: &'a str,
    method: &'a str,
    target: &'a str,
    version: ResponseVersion,
    spans: &'a [HeaderSpan],
}

#[cfg(test)]
impl<'a> BorrowedHead<'a> {
    /// Raw method token slice.
    #[must_use]
    pub(crate) const fn method(&self) -> &'a str {
        self.method
    }

    /// Raw request target slice.
    #[must_use]
    pub(crate) const fn target(&self) -> &'a str {
        self.target
    }

    /// Selected HTTP response version.
    #[must_use]
    pub(crate) const fn version(&self) -> ResponseVersion {
        self.version
    }

    /// Looks up the first header matching `name_lower` (ASCII case-insensitive) without allocating.
    #[must_use]
    pub(crate) fn header(&self, name_lower: &str) -> Option<&'a str> {
        self.spans.iter().find_map(|span| {
            let key = &self.raw[span.name.0..span.name.1];
            key.eq_ignore_ascii_case(name_lower)
                .then_some(&self.raw[span.value.0..span.value.1])
        })
    }

    /// Returns `true` when this borrowed head is a simple body-less `GET` eligible for fast-path checks.
    #[must_use]
    pub(crate) fn is_fast_get_candidate(&self) -> bool {
        self.method.eq_ignore_ascii_case("GET")
            && self.header("transfer-encoding").is_none()
            && self.header("upgrade").is_none()
            && self.header("origin").is_none()
            && self.header("access-control-request-method").is_none()
            && self.header("content-length").is_none_or(|v| v == "0")
    }
}

impl BorrowedHead<'_> {

    /// Materializes the borrowed head into an owned [`ParsedRequestHead`].
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`BadRequest`) on duplicate single-value headers or invalid targets.
    pub(crate) fn materialize(&self) -> Result<ParsedRequestHead, DomainError> {
        let mut headers: BTreeMap<String, String> = BTreeMap::new();
        for span in self.spans {
            let key = &self.raw[span.name.0..span.name.1];
            let value = &self.raw[span.value.0..span.value.1];
            let key_cow = if key.bytes().any(|b| b.is_ascii_uppercase()) {
                Cow::Owned(key.to_ascii_lowercase())
            } else {
                Cow::Borrowed(key)
            };
            insert_request_header(&mut headers, key_cow, value)?;
        }
        validate_request_headers(self.method, self.version, &headers)?;
        let path = normalize_request_target(self.method, self.target)?;
        Ok(ParsedRequestHead {
            method: self.method.to_ascii_uppercase(),
            path,
            headers,
            version: self.version,
        })
    }
}

/// Parses and validates an HTTP/1 head into reusable `spans` without heap allocations.
///
/// # Errors
///
/// Returns [`DomainError`] on malformed request lines, invalid header syntax, or header cap overflow.
pub(crate) fn parse_head_borrowed<'a>(
    mut head: &'a str,
    max_headers: Option<usize>,
    version_policy: HttpVersionPolicy,
    spans: &'a mut Vec<HeaderSpan>,
) -> Result<BorrowedHead<'a>, DomainError> {
    spans.clear();
    while let Some(stripped) = head.strip_prefix("\r\n") {
        head = stripped;
    }
    let mut lines = head.split("\r\n");
    let request_line = lines.next().ok_or_else(|| bad_request("missing request line"))?;
    let (method, target, version) = parse_request_line(request_line, version_policy)?;
    let mut cursor = request_line.len().saturating_add(2);
    let mut count = 0_usize;
    for line in lines {
        let line_start = cursor;
        cursor = cursor.saturating_add(line.len()).saturating_add(2);
        if line.is_empty() {
            continue;
        }
        count += 1;
        if max_headers.is_some_and(|limit| count > limit) {
            return Err(headers_too_large("too many headers"));
        }
        let (key, value) = validate_header_line_slices(line)?;
        let Some(colon) = line.find(':') else {
            return Err(bad_request("invalid header line"));
        };
        let k_start = line_start;
        let k_end = line_start.saturating_add(key.len());
        let raw_val = &line[colon + 1..];
        let trimmed_lead = raw_val.len().saturating_sub(raw_val.trim_start_matches([' ', '\t']).len());
        let v_start = line_start.saturating_add(colon + 1).saturating_add(trimmed_lead);
        let v_end = v_start.saturating_add(value.len());
        spans.push(HeaderSpan {
            name: (k_start, k_end),
            value: (v_start, v_end),
        });
    }
    Ok(BorrowedHead { raw: head, method, target, version, spans: spans.as_slice() })
}

/// Parsed and validated request head fields plus the selected response version.
pub(super) struct ParsedRequestHead {
    /// Upper-cased request method token.
    pub(super) method: String,
    /// Normalized origin-form request target (path plus optional query).
    pub(super) path: String,
    /// Normalized single-value request headers.
    pub(super) headers: BTreeMap<String, String>,
    /// Response-line version selected by the request.
    pub(super) version: ResponseVersion,
}

/// Writes an interim `100 Continue` response before the body is read.
pub(super) async fn write_continue<S: tokio::io::AsyncWrite + Unpin>(stream: &mut S) -> Result<(), DomainError> {
    use tokio::io::AsyncWriteExt as _;
    stream
        .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
        .await
        .map_err(|_err| bad_request("write 100 continue failed"))
}

/// True when the parsed head explicitly expects `100-continue` on HTTP/1.1.
pub(super) fn expects_continue(headers: &BTreeMap<String, String>, version: ResponseVersion) -> bool {
    matches!(version, ResponseVersion::Http11)
        && headers
            .get("expect")
            .is_some_and(|value| value.trim().eq_ignore_ascii_case("100-continue"))
}

/// Parses and validates the request line and every header line.
///
/// # Errors
///
/// Returns a [`DomainError`] (`BadRequest`) on malformed syntax, and
/// `HeadersTooLarge` when the header count cap is exceeded.
pub(super) fn parse_head_lines(
    head: &str,
    max_headers: Option<usize>,
    version_policy: HttpVersionPolicy,
) -> Result<ParsedRequestHead, DomainError> {
    let mut spans = Vec::new();
    let borrowed = parse_head_borrowed(head, max_headers, version_policy, &mut spans)?;
    borrowed.materialize()
}

fn parse_request_line(
    line: &str,
    version_policy: HttpVersionPolicy,
) -> Result<(&str, &str, ResponseVersion), DomainError> {
    if line.is_empty() {
        return Err(bad_request("missing request line"));
    }
    let mut parts = line.split(' ');
    let method = parts.next().filter(|part| !part.is_empty()).ok_or_else(|| bad_request("missing method"))?;
    let target = parts.next().filter(|part| !part.is_empty()).ok_or_else(|| bad_request("missing path"))?;
    let version = parts.next().filter(|part| !part.is_empty()).ok_or_else(|| bad_request("missing version"))?;
    if parts.next().is_some() {
        return Err(bad_request("invalid request line"));
    }
    if !method.bytes().all(is_tchar) {
        return Err(bad_request("invalid method"));
    }
    let version = match version {
        "HTTP/1.1" => ResponseVersion::Http11,
        "HTTP/1.0" if matches!(version_policy, HttpVersionPolicy::Allow10) => ResponseVersion::Http10,
        _ => return Err(bad_request("unsupported version")),
    };
    Ok((method, target, version))
}

fn normalize_request_target(method: &str, target: &str) -> Result<String, DomainError> {
    if target.is_empty() {
        return Err(bad_request("missing path"));
    }
    if target.bytes().any(|byte| !(0x21..=0x7e).contains(&byte)) {
        return Err(bad_request("invalid request target"));
    }
    if target.contains('#') {
        return Err(bad_request("request target fragment rejected"));
    }
    if target == "*" {
        return if method.eq_ignore_ascii_case("OPTIONS") {
            Ok(String::from("*"))
        } else {
            Err(bad_request("asterisk target requires options"))
        };
    }
    if target.starts_with('/') {
        return Ok(String::from(target));
    }
    let Some(rest) = strip_http_scheme(target) else {
        return Err(bad_request("unsupported request target"));
    };
    let split = rest.find(['/', '?']);
    let (authority, suffix) = match split {
        Some(index) => rest.split_at(index),
        None => (rest, ""),
    };
    if authority.is_empty()
        || authority.contains('@')
        || authority.bytes().any(|byte| byte.is_ascii_whitespace())
        || !host_is_valid(authority)
    {
        return Err(bad_request("invalid request authority"));
    }
    let path = if suffix.starts_with('/') {
        suffix.to_owned()
    } else if suffix.starts_with('?') {
        format!("/{suffix}")
    } else {
        String::from("/")
    };
    Ok(path)
}

fn strip_http_scheme(target: &str) -> Option<&str> {
    for prefix in ["http://", "https://"] {
        if target.len() >= prefix.len() && target[..prefix.len()].eq_ignore_ascii_case(prefix) {
            return Some(&target[prefix.len()..]);
        }
    }
    None
}

/// Validates one `name: value` header line without allocating.
fn validate_header_line_slices(line: &str) -> Result<(&str, &str), DomainError> {
    let (name, value) = line.split_once(':').ok_or_else(|| bad_request("invalid header"))?;
    if name.is_empty() || !name.bytes().all(is_tchar) {
        return Err(bad_request("invalid header name"));
    }
    if value.bytes().any(|byte| (byte < 0x20 && byte != b'\t') || byte == 0x7f) {
        return Err(bad_request("invalid header value"));
    }
    Ok((name, value.trim_matches(|ch| ch == ' ' || ch == '\t')))
}

/// Validates one header line without allocating unless the name needs lower-casing.
///
/// # Errors
///
/// Returns [`DomainError`] (`BadRequest`) on an invalid name token or value byte.
pub(crate) fn validate_header_line_borrowed(line: &str) -> Result<(Cow<'_, str>, &str), DomainError> {
    let (name, trimmed) = validate_header_line_slices(line)?;
    let key = if name.bytes().all(|byte| !byte.is_ascii_uppercase()) {
        Cow::Borrowed(name)
    } else {
        Cow::Owned(name.to_ascii_lowercase())
    };
    Ok((key, trimmed))
}

fn insert_request_header(
    headers: &mut BTreeMap<String, String>,
    key: Cow<'_, str>,
    value: &str,
) -> Result<(), DomainError> {
    match key.as_ref() {
        "host" => {
            if headers.contains_key("host") {
                return Err(bad_request("duplicate host header"));
            }
            if value.is_empty()
                || value.contains('@')
                || value.contains('/')
                || value.contains('?')
                || value.contains('#')
                || value.bytes().any(|byte| byte.is_ascii_whitespace() || byte < 0x20 || byte == 0x7f)
                || !host_is_valid(value)
            {
                return Err(bad_request("invalid host header"));
            }
            headers.insert(key.into_owned(), String::from(value));
        }
        "content-length" => {
            if headers.contains_key("content-length") {
                return Err(bad_request("duplicate content-length header"));
            }
            if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(bad_request("invalid content-length"));
            }
            headers.insert(key.into_owned(), String::from(value));
        }
        "content-type" => {
            if headers.contains_key("content-type") {
                return Err(bad_request("duplicate content-type header"));
            }
            headers.insert(key.into_owned(), String::from(value));
        }
        "authorization" | "x-api-key" => {
            if headers.contains_key(key.as_ref()) {
                return Err(bad_request("duplicate credential header"));
            }
            if value.is_empty() || value.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
                return Err(bad_request("invalid credential header"));
            }
            headers.insert(key.into_owned(), String::from(value));
        }
        "transfer-encoding" => {
            if headers.contains_key("transfer-encoding") {
                return Err(bad_request("duplicate transfer-encoding header"));
            }
            headers.insert(key.into_owned(), String::from(value));
        }
        _ => {
            if let Some(existing) = headers.get_mut(key.as_ref()) {
                existing.push_str(if key.as_ref() == "cookie" { "; " } else { ", " });
                existing.push_str(value);
            } else {
                headers.insert(key.into_owned(), String::from(value));
            }
        }
    }
    Ok(())
}

fn validate_request_headers(
    method: &str,
    version: ResponseVersion,
    headers: &BTreeMap<String, String>,
) -> Result<(), DomainError> {
    let http11 = matches!(version, ResponseVersion::Http11);
    if http11 && !headers.contains_key("host") {
        return Err(bad_request("missing host header"));
    }
    if headers.contains_key("transfer-encoding") && !http11 {
        return Err(bad_request("transfer-encoding requires http/1.1"));
    }
    if !http11
        && method.eq_ignore_ascii_case("POST")
        && !headers.contains_key("content-length")
        && !headers.contains_key("transfer-encoding")
    {
        return Err(bad_request("http/1.0 post requires content-length"));
    }
    Ok(())
}

#[cfg(test)]
mod duplicate_credential_tests {
    use super::parse_head_lines;
    use crate::server_config::HttpVersionPolicy;

    #[test]
    fn duplicate_credential_headers_are_rejected() {
        let duplicated = parse_head_lines(
            "GET / HTTP/1.1\r\nhost: example.test\r\nauthorization: Bearer one\r\nAuthorization: Bearer two\r\n\r\n",
            None,
            HttpVersionPolicy::Require11,
        );
        assert!(duplicated.is_err(), "duplicate Authorization must be rejected before authz");
        let duplicated_key = parse_head_lines(
            "GET / HTTP/1.1\r\nhost: example.test\r\nx-api-key: one\r\nX-Api-Key: two\r\n\r\n",
            None,
            HttpVersionPolicy::Require11,
        );
        assert!(duplicated_key.is_err(), "duplicate X-API-Key must be rejected");
        let single = parse_head_lines(
            "GET / HTTP/1.1\r\nhost: example.test\r\nauthorization: Bearer one\r\ncookie: a=1\r\nCookie: b=2\r\n\r\n",
            None,
            HttpVersionPolicy::Require11,
        );
        assert!(single.is_ok(), "single credential header and folded cookies stay valid");
    }

    #[test]
    fn borrowed_head_reuses_spans_and_matches_materialized_fields() {
        let mut spans = Vec::with_capacity(8);
        let raw = "GET /healthz HTTP/1.1\r\nHost: api.test\r\nX-Trace: abc\r\n\r\n";
        let borrowed = super::parse_head_borrowed(raw, None, HttpVersionPolicy::Require11, &mut spans)
            .expect("valid borrowed head");
        assert_eq!(borrowed.method(), "GET");
        assert_eq!(borrowed.target(), "/healthz");
        assert_eq!(borrowed.version(), super::ResponseVersion::Http11);
        assert_eq!(borrowed.header("host"), Some("api.test"));
        assert_eq!(borrowed.header("x-trace"), Some("abc"));
        assert!(borrowed.is_fast_get_candidate(), "plain GET is fast candidate");
        let parsed = borrowed.materialize().expect("materialize ok");
        assert_eq!(parsed.method, "GET");
        assert_eq!(parsed.path, "/healthz");
        assert_eq!(parsed.headers.get("x-trace").map(String::as_str), Some("abc"));

        let cors_raw = "GET /healthz HTTP/1.1\r\nHost: api.test\r\nOrigin: https://app.test\r\n\r\n";
        let cors = super::parse_head_borrowed(cors_raw, None, HttpVersionPolicy::Require11, &mut spans)
            .expect("valid cors head");
        assert!(!cors.is_fast_get_candidate(), "CORS-shaped GET must not fast-path");
    }
}
