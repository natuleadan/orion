//! Request-head parsing, strict HTTP/1 validation and interim-continue helpers.

use std::borrow::Cow;
use std::collections::BTreeMap;

use orion_contracts::DomainError;

use crate::http_probe::host_is_valid;
use orion_mux::http_util::{bad_request, headers_too_large, is_tchar};
use crate::server_config::HttpVersionPolicy;

use super::write::ResponseVersion;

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
    mut head: &str,
    max_headers: Option<usize>,
    version_policy: HttpVersionPolicy,
) -> Result<ParsedRequestHead, DomainError> {
    while let Some(stripped) = head.strip_prefix("\r\n") {
        head = stripped;
    }
    let mut lines = head.split("\r\n");
    let request_line = lines.next().ok_or_else(|| bad_request("missing request line"))?;
    let (method, target, version) = parse_request_line(request_line, version_policy)?;
    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    let mut count = 0_usize;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        count += 1;
        if max_headers.is_some_and(|limit| count > limit) {
            return Err(headers_too_large("too many headers"));
        }
        let (key, value) = validate_header_line_borrowed(line)?;
        insert_request_header(&mut headers, key, value)?;
    }
    validate_request_headers(method, version, &headers)?;
    let path = normalize_request_target(method, target)?;
    Ok(ParsedRequestHead {
        method: method.to_ascii_uppercase(),
        path,
        headers,
        version,
    })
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

/// Validates and normalizes one `name: value` header line.
///
/// # Errors
///
/// Returns [`DomainError`] (`BadRequest`) on an invalid name token or value byte.
/// Validates one header line without allocating unless the name needs lower-casing.
///
/// # Errors
///
/// Returns [`DomainError`] (`BadRequest`) on an invalid name token or value byte.
pub(crate) fn validate_header_line_borrowed(line: &str) -> Result<(Cow<'_, str>, &str), DomainError> {
    let (name, value) = line.split_once(':').ok_or_else(|| bad_request("invalid header"))?;
    if name.is_empty() || !name.bytes().all(is_tchar) {
        return Err(bad_request("invalid header name"));
    }
    if value.bytes().any(|byte| (byte < 0x20 && byte != b'\t') || byte == 0x7f) {
        return Err(bad_request("invalid header value"));
    }
    let trimmed = value.trim_matches(|ch| ch == ' ' || ch == '\t');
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
}
