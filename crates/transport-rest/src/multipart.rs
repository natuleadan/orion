//! Bounded `multipart/form-data` extractor without external dependencies.

use crate::error::RestError;
use crate::multipart_header::{MAX_BOUNDARY_BYTES, parse_part_header_block};

/// Limits applied while parsing an untrusted multipart body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MultipartLimits {
 /// Maximum number of parts.
    pub max_parts: usize,
 /// Maximum bytes per part across both fields and files.
    pub max_part_bytes: usize,
 /// Maximum total body bytes.
    pub max_total_bytes: usize,
 /// Maximum bytes in one field without a filename.
    pub max_field_bytes: usize,
 /// Maximum bytes in one file part with a filename.
    pub max_file_bytes: usize,
 /// Maximum number of file parts in one body.
    pub max_files: usize,
 /// Maximum bytes in one part header block.
    pub max_part_header_bytes: usize,
 /// Maximum header lines in one part header block.
    pub max_part_header_lines: usize,
}

impl Default for MultipartLimits {
    fn default() -> Self {
        Self {
            max_parts: 16,
            max_part_bytes: 1_048_576,
            max_total_bytes: 8 * 1_048_576,
            max_field_bytes: 65_536,
            max_file_bytes: 1_048_576,
            max_files: 8,
            max_part_header_bytes: 8 * 1024,
            max_part_header_lines: 32,
        }
    }
}

/// One decoded multipart field or file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultipartPart {
 /// Field name from `Content-Disposition`.
    pub name: String,
 /// Optional file name.
    pub filename: Option<String>,
 /// Optional part content type.
    pub content_type: Option<String>,
 /// Decoded part bytes.
    pub bytes: Vec<u8>,
}

/// Form view over parsed parts, split into fields and files.
///
/// Parts carrying a `filename` are files; the rest are fields.
/// Original relative order is preserved within each side.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MultipartFields {
    fields: Vec<MultipartPart>,
    files: Vec<MultipartPart>,
}

impl MultipartFields {
    /// Splits parsed `parts` into fields and files by filename presence.
    #[must_use]
    pub fn from_parts(parts: Vec<MultipartPart>) -> Self {
        let mut form = Self::default();
        for part in parts {
            if part.filename.is_some() {
                form.files.push(part);
            } else {
                form.fields.push(part);
            }
        }
        form
    }

    /// Returns the non-file parts in submission order.
    #[must_use]
    pub fn fields(&self) -> &[MultipartPart] {
        &self.fields
    }

    /// Returns the file parts in submission order.
    #[must_use]
    pub fn files(&self) -> &[MultipartPart] {
        &self.files
    }

    /// Returns the first field part named `name`, if any.
    #[must_use]
    pub fn field(&self, name: &str) -> Option<&MultipartPart> {
        self.fields.iter().find(|part| part.name == name)
    }

    /// Returns the first file part named `name`, if any.
    #[must_use]
    pub fn file(&self, name: &str) -> Option<&MultipartPart> {
        self.files.iter().find(|part| part.name == name)
    }

    /// Returns field `name` decoded as UTF-8 text, if present and valid.
    #[must_use]
    pub fn text(&self, name: &str) -> Option<&str> {
        self.field(name).and_then(|part| std::str::from_utf8(&part.bytes).ok())
    }

    /// Whether the form carries neither fields nor files.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.fields.is_empty() && self.files.is_empty()
    }

    /// Parses field `name` via [`core::str::FromStr`].
    ///
    /// # Errors
    ///
    /// Returns [`RestError::BadRequest`] when `name` is absent, invalid UTF-8 or fails to parse as `T`.
    pub fn field_as<T: core::str::FromStr>(&self, name: &str) -> Result<T, RestError> {
        let raw = self
            .text(name)
            .ok_or(RestError::BadRequest("missing or non-utf8 multipart field"))?;
        raw.parse::<T>()
            .map_err(|_err| RestError::BadRequest("invalid multipart field value"))
    }

    /// Parses optional field `name` via [`core::str::FromStr`], returning `Ok(None)` when absent.
    ///
    /// # Errors
    ///
    /// Returns [`RestError::BadRequest`] when `name` is present with invalid UTF-8 or fails to parse as `T`.
    pub fn optional_field_as<T: core::str::FromStr>(&self, name: &str) -> Result<Option<T>, RestError> {
        let Some(part) = self.field(name) else {
            return Ok(None);
        };
        let raw = std::str::from_utf8(&part.bytes)
            .map_err(|_err| RestError::BadRequest("invalid multipart field value"))?;
        raw.parse::<T>()
            .map(Some)
            .map_err(|_err| RestError::BadRequest("invalid multipart field value"))
    }

    /// Parses field `name` as strict JSON without external deserializers.
    ///
    /// # Errors
    ///
    /// Returns [`RestError::BadRequest`] when `name` is absent, invalid UTF-8 or invalid JSON.
    pub fn field_json(&self, name: &str) -> Result<orion_codec::JsonValue, RestError> {
        let raw = self
            .text(name)
            .ok_or(RestError::BadRequest("missing or non-utf8 multipart field"))?;
        orion_codec::parse_json(raw)
            .map_err(|_err| RestError::BadRequest("invalid multipart json field"))
    }

    /// Validates filenames and file extensions of all uploaded files against `allowed`.
    ///
    /// Rejects path separators, `..`, control bytes, missing filenames, or
    /// extensions absent from `allowed` (matching ASCII case-insensitively).
    ///
    /// # Errors
    ///
    /// Returns [`RestError::BadRequest`] for unsafe filenames or
    /// [`RestError::UnsupportedMediaType`] for disallowed extensions.
    pub fn validate_extensions(&self, allowed: &[&str]) -> Result<(), RestError> {
        for part in &self.files {
            let filename = part
                .filename
                .as_deref()
                .filter(|name| !name.is_empty())
                .ok_or(RestError::BadRequest("unsafe multipart filename"))?;
            check_safe_upload_name(filename)?;
            check_upload_extension(filename, allowed)?;
        }
        Ok(())
    }

    /// Validates all uploaded files against `allowed_mimes` by inspecting magic bytes.
    ///
    /// Prevents extension spoofing (such as renaming an executable to `.png`).
    ///
    /// # Errors
    ///
    /// Returns [`RestError::UnsupportedMediaType`] when detected magic bytes do not match `allowed_mimes`.
    pub fn validate_magic_mime(&self, allowed_mimes: &[&str]) -> Result<(), RestError> {
        for part in &self.files {
            let detected = detect_mime_from_bytes(&part.bytes);
            if !allowed_mimes
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(detected))
            {
                return Err(RestError::UnsupportedMediaType);
            }
        }
        Ok(())
    }
}

/// Rejects upload filenames that are not bare, safe base names.
///
/// # Errors
/// Returns [`RestError::BadRequest`] for empty names, path separators,
/// `..`, control bytes, or bidi controls.
pub(crate) fn check_safe_upload_name(filename: &str) -> Result<(), RestError> {
    if filename.is_empty()
        || filename.contains('/')
        || filename.contains('\\')
        || filename.contains("..")
        || filename.bytes().any(|b| b < 0x20 || b == 0x7f)
        || orion_security::contains_bidi_control(filename)
    {
        return Err(RestError::BadRequest("unsafe multipart filename"));
    }
    Ok(())
}

/// Checks the final extension of a (safe) upload filename against `allowed`.
///
/// # Errors
/// Returns [`RestError::BadRequest`] for a missing stem/extension and
/// [`RestError::UnsupportedMediaType`] when no allowed entry matches.
pub(crate) fn check_upload_extension(filename: &str, allowed: &[&str]) -> Result<(), RestError> {
    let Some((stem, final_ext)) = filename.rsplit_once('.') else {
        return Err(RestError::UnsupportedMediaType);
    };
    if stem.is_empty() || final_ext.is_empty() {
        return Err(RestError::BadRequest("unsafe multipart filename"));
    }
    let ok = allowed.iter().any(|candidate| {
        let clean = candidate.strip_prefix('.').unwrap_or(candidate);
        if clean.is_empty() {
            return false;
        }
        if clean.contains('.') {
            let needed = clean.len() + 1;
            filename.len() > needed
                && filename.as_bytes()[filename.len() - needed] == b'.'
                && filename[filename.len() - clean.len()..].eq_ignore_ascii_case(clean)
        } else {
            final_ext.eq_ignore_ascii_case(clean)
        }
    });
    if !ok {
        return Err(RestError::UnsupportedMediaType);
    }
    Ok(())
}

/// Policy governing whether content sniffing may return active markup or script
/// media types (HTML, XML, SVG, or PostScript).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum ScriptableSniff {
    /// Never return scriptable MIME types (safe default for serving uploads).
    #[default]
    Deny,
    /// Detect scriptable MIME types (useful for rejecting disguised uploads).
    Allow,
}

/// Identifies common binary and text media types while refusing active markup
/// and script media types by default.
#[must_use]
pub fn sniff_mime(bytes: &[u8]) -> &'static str {
    sniff_mime_with(bytes, ScriptableSniff::Deny)
}

/// Sniffs common binary and text MIME types under an explicit [`ScriptableSniff`] policy.
#[must_use]
pub fn sniff_mime_with(bytes: &[u8], scriptable: ScriptableSniff) -> &'static str {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return "image/png";
    }
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return "image/jpeg";
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return "image/gif";
    }
    if bytes.len() >= 12 && bytes.starts_with(b"RIFF") && &bytes[8..12] == b"WEBP" {
        return "image/webp";
    }
    if bytes.starts_with(b"%PDF-") {
        return "application/pdf";
    }
    if bytes.starts_with(b"%!PS-") {
        return if scriptable == ScriptableSniff::Allow {
            "application/postscript"
        } else {
            "application/octet-stream"
        };
    }
    if bytes.starts_with(b"PK\x03\x04") {
        return "application/zip";
    }
    if bytes.starts_with(&[0x1F, 0x8B]) {
        return "application/gzip";
    }
    let sample = &bytes[..bytes.len().min(512)];
    let trimmed = {
        let mut start = 0_usize;
        while start < sample.len() && matches!(sample[start], b' ' | b'\t' | b'\r' | b'\n') {
            start += 1;
        }
        &sample[start..]
    };
    if trimmed.starts_with(b"{") || trimmed.starts_with(b"[") {
        return "application/json";
    }
    if scriptable == ScriptableSniff::Allow {
        if (trimmed.len() >= 4 && trimmed[..4].eq_ignore_ascii_case(b"<htm"))
            || (trimmed.len() >= 9 && trimmed[..9].eq_ignore_ascii_case(b"<!doctype"))
        {
            return "text/html";
        }
        if trimmed.len() >= 4 && trimmed[..4].eq_ignore_ascii_case(b"<svg") {
            return "image/svg+xml";
        }
        if trimmed.len() >= 5 && trimmed[..5].eq_ignore_ascii_case(b"<?xml") {
            return "text/xml";
        }
    }
    if !sample.is_empty()
        && core::str::from_utf8(sample).is_ok()
        && !sample.iter().any(|&b| b < 0x09 || (b > 0x0D && b < 0x20))
    {
        return "text/plain";
    }
    "application/octet-stream"
}

/// Sniffs common binary and text MIME types from leading magic bytes, including
/// scriptable markup detection for upload allowlist checks.
///
/// For serving untrusted files over HTTP, prefer [`sniff_mime`] so uploaded
/// HTML/SVG/XML cannot be promoted to browser-executable content types.
#[must_use]
pub fn detect_mime_from_bytes(bytes: &[u8]) -> &'static str {
    sniff_mime_with(bytes, ScriptableSniff::Allow)
}

/// Parses a bounded `multipart/form-data` body.
///
/// # Errors
///
/// Returns [`RestError`] on malformed boundaries, unsupported content types or
/// limit violations.
pub fn parse_multipart(
    body: &[u8],
    content_type: &str,
    limits: MultipartLimits,
) -> Result<Vec<MultipartPart>, RestError> {
    if body.len() > limits.max_total_bytes {
        return Err(RestError::PayloadLimitExceeded);
    }
    let boundary = boundary_from(content_type)?;
    if boundary.is_empty() || boundary.len() > MAX_BOUNDARY_BYTES {
        return Err(RestError::BadRequest("invalid multipart boundary"));
    }
    let delimiter = format!("--{boundary}");
    let anchored = format!("\r\n{delimiter}");
    // Anchored delimiter lines only: at body start or after CRLF, followed by
    // optional transport padding and then CRLF (next part) or `--` (closing).
    // Preamble before the first marker and epilogue after closing are skipped,
    // and boundary-like bytes inside part content never split a part.
    let mut markers: Vec<usize> = Vec::new();
    let mut search = 0_usize;
    while let Some(pos) = find_subslice(&body[search..], anchored.as_bytes()) {
        let start_at = search + pos + 2;
        search = start_at + delimiter.len();
        let mut after = start_at + delimiter.len();
        while after < body.len() && (body[after] == b' ' || body[after] == b'\t') {
            after += 1;
        }
        if after >= body.len() || body[after..].starts_with(b"--") || body[after..].starts_with(b"\r\n") {
            markers.push(start_at);
        }
    }
    if body.starts_with(delimiter.as_bytes()) {
        let mut after = delimiter.len();
        while after < body.len() && (body[after] == b' ' || body[after] == b'\t') {
            after += 1;
        }
        if after >= body.len() || body[after..].starts_with(b"--") || body[after..].starts_with(b"\r\n") {
            markers.insert(0, 0);
        }
    }
    let mut parts = Vec::new();
    let mut files = 0_usize;
    let mut saw_closing = false;
    for (index, &marker) in markers.iter().enumerate() {
        let mut cursor = marker + delimiter.len();
        while cursor < body.len() && (body[cursor] == b' ' || body[cursor] == b'\t') {
            cursor += 1;
        }
        if body[cursor..].starts_with(b"--") {
            saw_closing = true;
            break;
        }
        if !body[cursor..].starts_with(b"\r\n") {
            continue;
        }
        let segment_start = cursor + 2;
        let segment_end = markers.get(index + 1).map_or(body.len(), |next| next.saturating_sub(2));
        if segment_end < segment_start {
            continue;
        }
        let segment = &body[segment_start..segment_end];
        if segment.is_empty() {
            continue;
        }
        let split = find_subslice(segment, b"\r\n\r\n")
            .ok_or(RestError::BadRequest("multipart part has no header terminator"))?;
        if split > limits.max_part_header_bytes {
            return Err(RestError::PayloadLimitExceeded);
        }
        let raw_value = &segment[split + 4..];
        let value = raw_value.strip_suffix(b"\r\n").unwrap_or(raw_value);
        let (name, filename, part_type) = parse_part_header_block(&segment[..split], &limits)?;
        let is_upload = filename.is_some();
        let over_limit = value.len() > limits.max_part_bytes
            || (is_upload && value.len() > limits.max_file_bytes)
            || (!is_upload && value.len() > limits.max_field_bytes);
        if over_limit {
            return Err(RestError::PayloadLimitExceeded);
        }
        if is_upload {
            files += 1;
            if files > limits.max_files {
                return Err(RestError::PayloadLimitExceeded);
            }
        }
        if parts.len() >= limits.max_parts {
            return Err(RestError::PayloadLimitExceeded);
        }
        parts.push(MultipartPart {
            name,
            filename,
            content_type: part_type,
            bytes: value.to_vec(),
        });
    }
    if !saw_closing {
        return Err(RestError::BadRequest("multipart closing delimiter missing"));
    }
    Ok(parts)
}

/// Deterministic fuzz entry for the multipart extractor.
pub fn fuzz_parse_multipart(data: &[u8]) {
    let _ = parse_multipart(
        data,
        "multipart/form-data; boundary=b",
        MultipartLimits::default(),
    );
}

pub(crate) fn boundary_from(content_type: &str) -> Result<&str, RestError> {
    let mut base = content_type.split(';');
    if !base
        .next()
        .unwrap_or("")
        .trim()
        .eq_ignore_ascii_case("multipart/form-data")
    {
        return Err(RestError::UnsupportedMediaType);
    }
    for param in base {
        let (name, value) = param.split_once('=').unwrap_or(("", ""));
        if name.trim().eq_ignore_ascii_case("boundary") {
            return Ok(value.trim().trim_matches('"'));
        }
    }
    Err(RestError::BadRequest("missing multipart boundary"))
}



pub(crate) fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
#[path = "multipart_tests.rs"]
mod tests;
