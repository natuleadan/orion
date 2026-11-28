//! Fuzz-target entry helper and safe key sanitization for REST extractors.

use crate::router::{parse_query_strict, sanitize_csv_cell};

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

/// Fuzz-target entry helper for `fuzz_rest_extractors`.
pub fn fuzz_parse_rest(data: &[u8]) {
    if let Ok(s) = core::str::from_utf8(data) {
        let _ = parse_query_strict(s);
        let _ = sanitize_csv_cell(s);
        let _ = sanitize_asset_key(s);
        let _ = parse_byte_range(s, 4_096);
    }
}
