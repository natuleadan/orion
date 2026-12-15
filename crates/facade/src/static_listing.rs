//! Directory listing and download-disposition helpers for static serving.

use std::collections::BTreeMap;
use std::path::Path;

use orion_contracts::{DomainError, ErrorKind, OperationOutput};

use super::BodyMode;

/// Renders a sorted HTML directory listing for `dir`.
pub(super) fn browse_listing(
    dir: &Path,
    body_mode: BodyMode,
    cache_control: &str,
    base_path: &str,
) -> Result<OperationOutput, DomainError> {
    use std::fmt::Write as _;

    let mut entries: Vec<(String, bool)> = Vec::new();
    let read = std::fs::read_dir(dir).map_err(|_err| {
        DomainError::new(ErrorKind::NotFound, "STATIC_NOT_FOUND", "static directory not readable")
    })?;
    for entry in read.flatten() {
        let is_dir = entry.file_type().is_ok_and(|kind| kind.is_dir());
        entries.push((entry.file_name().to_string_lossy().into_owned(), is_dir));
    }
    entries.sort();
    let mut html = String::from("<!DOCTYPE html><html><body><ul>");
    for (name, is_dir) in &entries {
        let suffix = if *is_dir { "/" } else { "" };
        let href = format!("{base_path}{}", href_escape(name));
        let _ = write!(
            html,
            "<li><a href=\"{href}{suffix}\">{}{}</a></li>",
            html_escape(name),
            suffix
        );
    }
    html.push_str("</ul></body></html>");
    let full_len = html.len().to_string();
    let payload = match body_mode {
        BodyMode::Full => html.into_bytes(),
        BodyMode::HeadOnly => Vec::new(),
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

/// Builds a sanitized `Content-Disposition: attachment` value for `path`.
pub(super) fn attachment_header(path: &Path) -> String {
    let raw = path
        .file_name()
        .map_or("download", |name| name.to_str().unwrap_or("download"));
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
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
    format!("attachment; filename=\"{cleaned}\"")
}

fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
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
