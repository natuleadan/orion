//! Directory listing and download-disposition helpers for static serving.

use std::collections::BTreeMap;
use std::path::Path;

use orion_contracts::{DomainError, ErrorKind, OperationOutput};

use super::RequestMode;

/// Renders a sorted HTML directory listing for `dir`, hiding dot entries.
pub(super) fn browse_listing(
    dir: &Path,
    mode: RequestMode,
    cache_control: &str,
    base_path: &str,
) -> Result<OperationOutput, DomainError> {
    use std::fmt::Write as _;

    let mut entries: Vec<(String, bool)> = Vec::new();
    let read = std::fs::read_dir(dir).map_err(|_err| {
        DomainError::new(ErrorKind::NotFound, "STATIC_NOT_FOUND", "static directory not readable")
    })?;
    for entry in read.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        let is_dir = entry.file_type().is_ok_and(|kind| kind.is_dir());
        entries.push((name, is_dir));
    }
    entries.sort();
    let mut html = String::from("<!DOCTYPE html><html><body><ul>");
    let escaped_base = html_escape(base_path);
    for (name, is_dir) in &entries {
        let suffix = if *is_dir { "/" } else { "" };
        let href = format!("{escaped_base}{}", href_escape(name));
        let _ = write!(
            html,
            "<li><a href=\"{href}{suffix}\">{}{}</a></li>",
            html_escape(name),
            suffix
        );
    }
    html.push_str("</ul></body></html>");
    let full_len = html.len().to_string();
    let payload = match mode {
        RequestMode::Get => html.into_bytes(),
        RequestMode::Head => Vec::new(),
    };
    let mut out = OperationOutput {
        status: 200,
        payload,
        metadata: BTreeMap::new(),
    };
    out.metadata
        .insert(String::from("content-type"), String::from("text/html; charset=utf-8"));
    out.metadata.insert(String::from("content-length"), full_len);
    out.metadata
        .insert(String::from("cache-control"), String::from(cache_control));
    Ok(out)
}

/// Builds a sanitized `Content-Disposition: attachment` value with RFC 5987 `filename*` when needed.
pub(super) fn attachment_header(path: &Path) -> String {
    let raw = path
        .file_name()
        .map_or("download", |name| name.to_str().unwrap_or("download"));
    let cleaned: String = raw
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_') {
                ch
            } else {
                '_'
            }
        })
        .collect();
    let cleaned = if cleaned.is_empty() {
        String::from("download")
    } else {
        cleaned
    };
    if raw.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_')) && !raw.is_empty() {
        return format!("attachment; filename=\"{cleaned}\"");
    }
    let mut encoded = String::with_capacity(raw.len());
    for byte in raw.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(*byte, b'!' | b'#' | b'$' | b'&' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~') {
            encoded.push(char::from(*byte));
        } else {
            use std::fmt::Write as _;
            let _ = write!(encoded, "%{byte:02X}");
        }
    }
    format!("attachment; filename=\"{cleaned}\"; filename*=UTF-8''{encoded}")
}

fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn href_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &byte in input.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::attachment_header;
    use std::path::Path;

    #[test]
    fn attachment_header_escapes_non_ascii_and_controls() {
        assert_eq!(
            attachment_header(Path::new("/tmp/file.txt")),
            "attachment; filename=\"file.txt\"",
            "ascii name stays simple"
        );
        let unicode = attachment_header(Path::new("/tmp/r\u{00e9}sum\u{00e9}.pdf"));
        assert!(unicode.contains("filename*=UTF-8''r%C3%A9sum%C3%A9.pdf"), "rfc5987 value: {unicode}");
        let evil = attachment_header(Path::new("/tmp/a\r\nb.txt"));
        assert!(!evil.contains('\r') && !evil.contains('\n'), "controls escaped: {evil}");
    }
}
