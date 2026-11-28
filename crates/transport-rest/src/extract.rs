//! Fuzz-target entry helper and safe key sanitization for REST extractors.

use crate::error::RestError;
use crate::router::{
    DuplicateParamPolicy, check_header_block_limits, etag_matches, negotiate_accept,
    parse_form_urlencoded, parse_query_strict, require_content_type, sanitize_csv_cell,
};

/// Sanitizes an asset or extractor key rejecting traversal (`..`, NUL, backslashes).
pub fn sanitize_asset_key(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.contains('\0') || raw.contains('\\') {
        return None;
    }
    let mut parts = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return None;
        }
        parts.push(seg);
    }
    Some(parts.join("/"))
}

/// Parses an inverted-safe `Range: bytes=start-end` header (`u64` bounds).
pub fn parse_byte_range(header: &str, total_len: u64) -> Option<(u64, u64)> {
    let spec = header.trim().strip_prefix("bytes=")?;
    let (s_str, e_str) = spec.split_once('-')?;
    let start: u64 = s_str.parse().ok()?;
    let end: u64 = if e_str.is_empty() {
        total_len.checked_sub(1)?
    } else {
        e_str.parse().ok()?
    };
    if start > end || end >= total_len {
        return None;
    }
    Some((start, end))
}

/// Rejects unsafe request-target queries (control characters, fragments, or HPP duplicates).
pub fn query_is_safe(query: &str) -> bool {
    if query.chars().any(|ch| ch.is_control() || ch == '#') {
        return false;
    }
    query.is_empty() || parse_query_strict(query).is_ok()
}

/// Requires a non-empty HTTP/1.1 `Host` header (case-insensitive).
///
/// # Errors
///
/// Returns [`RestError::BadRequest`] when `Host` is missing or blank.
pub fn require_host(headers: &[(String, String)]) -> Result<&str, RestError> {
    let mut found: Option<&str> = None;
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("host") {
            if found.is_some() {
                return Err(RestError::BadRequest("duplicate Host header"));
            }
            let host = value.trim();
            if host.is_empty()
                || host.contains('@')
                || host.chars().any(|ch| ch.is_control() || ch.is_whitespace())
            {
                return Err(RestError::BadRequest("invalid Host header"));
            }
            found = Some(host);
        }
    }
    found.ok_or(RestError::BadRequest("missing Host header"))
}

/// Rejects HTTP/1.1 request-smuggling patterns (`CL` + `TE: chunked`, divergent `Content-Length`).
///
/// # Errors
///
/// Returns [`RestError::BadRequest`] on `CL` + `TE: chunked` coexistence or on
/// multiple `Content-Length` values that disagree.
pub fn reject_smuggling(headers: &[(String, String)]) -> Result<(), RestError> {
    let mut lengths: Vec<&str> = Vec::new();
    let mut chunked = false;
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("content-length") {
            lengths.push(value.trim());
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            for coding in value.split(',') {
                if coding.trim().eq_ignore_ascii_case("chunked") {
                    chunked = true;
                }
            }
        }
    }
    if chunked && !lengths.is_empty() {
        return Err(RestError::BadRequest("clashing Content-Length and Transfer-Encoding"));
    }
    let mut distinct = lengths.iter();
    if let Some(first) = distinct.next() {
        if distinct.any(|other| *other != *first) {
            return Err(RestError::BadRequest("divergent Content-Length values"));
        }
    }
    Ok(())
}

/// Fuzz-target entry helper for `fuzz_rest_extractors`.
pub fn fuzz_parse_rest(data: &[u8]) {
    if let Ok(s) = core::str::from_utf8(data) {
        let _ = parse_query_strict(s);
        let _ = parse_form_urlencoded(s, DuplicateParamPolicy::Reject);
        let _ = sanitize_csv_cell(s);
        let _ = sanitize_asset_key(s);
        let _ = parse_byte_range(s, 4_096);
        let _ = require_content_type(Some(s), "application/json");
        let pairs = [(String::from("Host"), String::from(s))];
        let _ = require_host(&pairs);
        let _ = reject_smuggling(&pairs);
        let _ = check_header_block_limits([("k", s)], 64, 8_192);
        let _ = etag_matches(Some(s), "\"etag\"");
        let _ = negotiate_accept(Some(s), &["application/json"]);
        #[cfg(feature = "assets")]
        crate::assets::fuzz_parse_assets(data);
    }
}
