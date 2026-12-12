//! Bounded `multipart/form-data` extractor without external dependencies.

use crate::error::RestError;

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
    pub max_field_size: usize,
 /// Maximum bytes in one file part with a filename.
    pub max_file_size: usize,
 /// Maximum number of file parts in one body.
    pub max_files: usize,
}

impl Default for MultipartLimits {
    fn default() -> Self {
        Self {
            max_parts: 16,
            max_part_bytes: 1_048_576,
            max_total_bytes: 8 * 1_048_576,
            max_field_size: 65_536,
            max_file_size: 1_048_576,
            max_files: 8,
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
    if boundary.is_empty() || boundary.len() > 200 {
        return Err(RestError::BadRequest("invalid multipart boundary"));
    }
    let delimiter = format!("--{boundary}");
    let closing = format!("{delimiter}--");
    let segments = split_bytes(body, delimiter.as_bytes());
    let mut parts = Vec::new();
    let mut files = 0_usize;
    for segment in segments {
        if segment.starts_with(closing.as_bytes()) || segment.is_empty() {
            continue;
        }
        let segment = strip_crlf(segment);
        if segment.is_empty() || segment.starts_with(b"--") {
            continue;
        }
        let split = find_subslice(segment, b"\r\n\r\n")
            .ok_or(RestError::BadRequest("multipart part has no header terminator"))?;

        let head = std::str::from_utf8(&segment[..split])
            .map_err(|_err| RestError::BadRequest("invalid multipart header"))?;
        let raw_value = &segment[split + 4..];
        let value = raw_value.strip_suffix(b"\r\n").unwrap_or(raw_value);
        let mut name = None;
        let mut filename = None;
        let mut part_type = None;
        for line in head.split("\r\n") {
            let (key, val) = line.split_once(':').unwrap_or(("", ""));
            if key.eq_ignore_ascii_case("content-disposition") {
                for param in val.split(';').skip(1) {
                    let (pname, pval) = param.split_once('=').unwrap_or(("", ""));
                    let clean = pval.trim().trim_matches('"');
                    match pname.trim() {
                        "name" => name = Some(clean.to_owned()),
                        "filename" => filename = Some(clean.to_owned()),
                        _ => {}
                    }
                }
            } else if key.eq_ignore_ascii_case("content-type") {
                part_type = Some(val.trim().to_owned());
            }
        }
        let Some(name) = name else {
            return Err(RestError::BadRequest("multipart part has no name"));
        };
        let is_file = filename.is_some();
        let over_limit = value.len() > limits.max_part_bytes
            || (is_file && value.len() > limits.max_file_size)
            || (!is_file && value.len() > limits.max_field_size);
        if over_limit {
            return Err(RestError::PayloadLimitExceeded);
        }
        if is_file {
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

fn boundary_from(content_type: &str) -> Result<&str, RestError> {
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

fn split_bytes<'a>(body: &'a [u8], delimiter: &[u8]) -> Vec<&'a [u8]> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut search = 0;
    while let Some(pos) = find_subslice(&body[search..], delimiter) {
        let index = search + pos;
        if index > start {
            out.push(&body[start..index]);
        }
        start = index + delimiter.len();
        search = start;
    }
    if start < body.len() {
        out.push(&body[start..]);
    }
    out
}

fn strip_crlf(mut value: &[u8]) -> &[u8] {
    if value.starts_with(b"--") {
        if let Some(pos) = find_subslice(value, b"\r\n") {
            value = &value[pos + 2..];
        }
    }
    while value.starts_with(b"\r\n") {
        value = &value[2..];
    }
    value
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body() -> Vec<u8> {
        b"--b\r\nContent-Disposition: form-data; name=\"field\"\r\n\r\nvalue\r\n--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\nhello\r\n--b--\r\n".to_vec()
    }

    #[test]
    fn parses_fields_and_files() {
        let parts = parse_multipart(&body(), "multipart/form-data; boundary=b", MultipartLimits::default())
            .expect("parsed");
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0].name, "field");
        assert_eq!(parts[0].bytes, b"value");
        assert_eq!(parts[1].filename.as_deref(), Some("a.txt"));
        assert_eq!(parts[1].content_type.as_deref(), Some("text/plain"));
    }

    #[test]
    fn rejects_wrong_content_type() {
        let err = parse_multipart(&body(), "application/json", MultipartLimits::default())
            .expect_err("rejected");
        assert_eq!(err, RestError::UnsupportedMediaType);
    }

    #[test]
    fn rejects_missing_boundary() {
        let err = parse_multipart(&body(), "multipart/form-data", MultipartLimits::default())
            .expect_err("rejected");
        assert_eq!(err, RestError::BadRequest("missing multipart boundary"));
    }

    #[test]
    fn enforces_part_limit() {
        let limits = MultipartLimits {
            max_parts: 1,
            ..MultipartLimits::default()
        };
        assert!(parse_multipart(&body(), "multipart/form-data; boundary=b", limits).is_err());
    }

    #[test]
    fn enforces_total_limit() {
        let limits = MultipartLimits {
            max_total_bytes: 8,
            ..MultipartLimits::default()
        };
        let err = parse_multipart(&body(), "multipart/form-data; boundary=b", limits)
            .expect_err("rejected");
        assert_eq!(err, RestError::PayloadLimitExceeded);
    }

    fn file_body() -> Vec<u8> {
        b"--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.bin\"\r\n\r\n12345\r\n--b--\r\n".to_vec()
    }

    #[test]
    fn enforces_independent_field_file_and_count_limits() {
        let content_type = "multipart/form-data; boundary=b";
        let limits = MultipartLimits {
            max_field_size: 4,
            ..MultipartLimits::default()
        };
        assert_eq!(
            parse_multipart(&body(), content_type, limits).expect_err("field rejected"),
            RestError::PayloadLimitExceeded
        );
        let limits = MultipartLimits {
            max_file_size: 4,
            ..MultipartLimits::default()
        };
        assert_eq!(
            parse_multipart(&file_body(), content_type, limits).expect_err("file rejected"),
            RestError::PayloadLimitExceeded
        );
        let limits = MultipartLimits {
            max_files: 0,
            ..MultipartLimits::default()
        };
        assert_eq!(
            parse_multipart(&file_body(), content_type, limits).expect_err("count rejected"),
            RestError::PayloadLimitExceeded
        );
        let limits = MultipartLimits {
            max_field_size: 1,
            max_file_size: 5,
            max_files: 1,
            ..MultipartLimits::default()
        };
        let parts = parse_multipart(&file_body(), content_type, limits).expect("file allowed");
        assert_eq!(parts[0].filename.as_deref(), Some("a.bin"));
        assert_eq!(parts[0].bytes, b"12345");
    }

    #[test]
    fn form_view_splits_fields_and_files_in_order() {
        let parts = parse_multipart(&body(), "multipart/form-data; boundary=b", MultipartLimits::default())
            .expect("parsed");
        let form = MultipartFields::from_parts(parts);
        assert_eq!(form.fields().len(), 1);
        assert_eq!(form.files().len(), 1);
        assert_eq!(form.text("field"), Some("value"));
        assert_eq!(form.file("file").and_then(|part| part.filename.as_deref()), Some("a.txt"));
        assert_eq!(form.field("absent"), None);
        assert_eq!(form.file("field"), None, "fields are not files");
        assert!(!form.is_empty());
        assert!(MultipartFields::default().is_empty());
    }

    #[test]
    fn typed_field_helpers_parse_and_reject_invalid_values() {
        let payload = b"--b\r\nContent-Disposition: form-data; name=\"count\"\r\n\r\n42\r\n--b\r\nContent-Disposition: form-data; name=\"flag\"\r\n\r\ntrue\r\n--b\r\nContent-Disposition: form-data; name=\"meta\"\r\n\r\n{\"tier\":2}\r\n--b\r\nContent-Disposition: form-data; name=\"bad\"\r\n\r\n{broken\r\n--b\r\nContent-Disposition: form-data; name=\"raw\"\r\n\r\n\xff\xfe\r\n--b--\r\n";
        let parts = parse_multipart(payload, "multipart/form-data; boundary=b", MultipartLimits::default())
            .expect("parsed");
        let form = MultipartFields::from_parts(parts);
        assert_eq!(form.field_as::<u32>("count").expect("count"), 42);
        assert_eq!(form.optional_field_as::<bool>("flag").expect("flag"), Some(true));
        assert_eq!(form.optional_field_as::<bool>("missing").expect("missing"), None);
        let meta = form.field_json("meta").expect("json");
        assert!(matches!(meta, orion_codec::JsonValue::Object(_)));
        assert_eq!(
            form.field_as::<u32>("missing").expect_err("absent"),
            RestError::BadRequest("missing or non-utf8 multipart field")
        );
        assert_eq!(
            form.field_as::<u32>("flag").expect_err("bad u32"),
            RestError::BadRequest("invalid multipart field value")
        );
        assert_eq!(
            form.field_json("bad").expect_err("malformed json"),
            RestError::BadRequest("invalid multipart json field")
        );
        assert_eq!(
            form.optional_field_as::<u32>("raw").expect_err("non-utf8 optional field"),
            RestError::BadRequest("invalid multipart field value")
        );
        assert_eq!(
            form.field_json("raw").expect_err("non-utf8 json field"),
            RestError::BadRequest("missing or non-utf8 multipart field")
        );
    }
}
