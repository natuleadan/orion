//! Opt-in static file serving adapter over `orion_transport_rest` validators and byte ranges.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use std::time::UNIX_EPOCH;

use orion_contracts::{
    BoxFuture, CallContext, DomainError, ErrorKind, OperationCall, OperationInvoker,
    OperationOutput,
};

#[path = "static_encoding.rs"]
mod encoding;

#[path = "static_listing.rs"]
mod listing;
#[path = "static_range.rs"]
mod range_impl;
#[path = "static_response.rs"]
mod response;

use response::FileRepresentation;

#[path = "static_policy.rs"]
mod policy;

pub use policy::{HiddenPathPolicy, StaticFallbackPolicy};

/// Configuration for [`StaticFilesInvoker`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticFilesConfig {
    root: PathBuf,
    url_prefix: String,
    max_file_bytes: usize,
    cache_control: String,
    index_names: Vec<String>,
    browse: bool,
    download_attachment: bool,
    hidden_path_policy: HiddenPathPolicy, fallback: StaticFallbackPolicy, max_ranges: usize,
}

impl StaticFilesConfig {
    /// Creates a static file configuration rooted at `root`.
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            url_prefix: String::from("/static"),
            max_file_bytes: 8 * 1024 * 1024,
            cache_control: String::from("public, max-age=60"),
            index_names: vec![String::from("index.html")],
            browse: false,
            download_attachment: false,
            hidden_path_policy: HiddenPathPolicy::WellKnownOnly, fallback: StaticFallbackPolicy::None, max_ranges: 0,
        }
    }

    /// Sets the URL path prefix stripped before resolving files (default `"/static"`).
    #[must_use]
    pub fn with_url_prefix(mut self, prefix: &str) -> Self {
        let trimmed = prefix.trim_end_matches('/');
        self.url_prefix = if trimmed.is_empty() {
            String::new()
        } else if trimmed.starts_with('/') {
            String::from(trimmed)
        } else {
            format!("/{trimmed}")
        };
        self
    }

    /// Sets the maximum parsed `Range` elements (`0` = default 16).
    #[must_use]
    pub const fn with_max_ranges(mut self, max_ranges: usize) -> Self { self.max_ranges = max_ranges; self }

    /// Sets the maximum file size served in bytes (default `8 MiB`).
    #[must_use]
    pub const fn with_max_file_bytes(mut self, max_file_bytes: usize) -> Self {
        self.max_file_bytes = if max_file_bytes == 0 { 1 } else { max_file_bytes };
        self
    }

    /// Overrides the `Cache-Control` response header.
    #[must_use]
    pub fn with_cache_control(mut self, value: &str) -> Self {
        self.cache_control = String::from(value);
        self
    }

    /// Sets or disables the directory index file name (default `Some("index.html")`).
    #[must_use]
    pub fn with_index_file(mut self, index_file: Option<&str>) -> Self {
        self.index_names = index_file.map_or_else(Vec::new, |name| vec![String::from(name)]);
        self
    }

    /// Sets the ordered directory index candidates tried before browse fallback.
    #[must_use]
    pub fn with_index_names(mut self, names: &[&str]) -> Self {
        self.index_names = names.iter().map(|name| String::from(*name)).collect();
        self
    }

    /// Enables directory listings when no index candidate exists.
    #[must_use]
    pub const fn with_browse(mut self) -> Self {
        self.browse = true;
        self
    }

    /// Serves files with a `Content-Disposition: attachment` header.
    #[must_use]
    pub const fn with_download_attachment(mut self) -> Self {
        self.download_attachment = true;
        self
    }

    /// Sets the hidden-files policy applied to URI segments and resolved paths (listings always omit dot entries).
    #[must_use]
    pub const fn with_hidden_path_policy(mut self, policy: HiddenPathPolicy) -> Self {
        self.hidden_path_policy = policy;
        self
    }

    /// Returns the configured hidden-files policy.
    #[must_use]
    pub const fn hidden_path_policy(&self) -> HiddenPathPolicy {
        self.hidden_path_policy
    }
}

/// Request method supported by the static-files adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RequestMode {
    /// Serve response headers and body bytes (`GET`).
    Get,
    /// Serve response headers only (`HEAD`).
    Head,
}

/// Opt-in [`OperationInvoker`] serving static files from a local root directory.
#[derive(Debug, Clone)]
pub struct StaticFilesInvoker {
    config: StaticFilesConfig,
}

impl StaticFilesInvoker {
    /// Creates a new [`StaticFilesInvoker`] with `config`.
    #[must_use]
    pub const fn new(config: StaticFilesConfig) -> Self {
        Self { config }
    }

    /// Serves one static file request with traversal protection, validators, ranges and negotiation.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] with `MethodNotAllowed`, `Forbidden`, `NotFound`, or `InvalidInput`.
    pub fn serve_request(
        &self,
        method: &str,
        raw_path: &str,
        headers: &BTreeMap<String, String>,
    ) -> Result<OperationOutput, DomainError> {
        let mode = if method.eq_ignore_ascii_case("GET") {
            RequestMode::Get
        } else if method.eq_ignore_ascii_case("HEAD") {
            RequestMode::Head
        } else {
            return Err(DomainError::new(
                ErrorKind::MethodNotAllowed,
                "STATIC_METHOD_NOT_ALLOWED",
                "static files only support GET and HEAD",
            ));
        };

        let path_only = raw_path.split('?').next().unwrap_or(raw_path);
        let rel = self.strip_prefix(path_only)?;
        let decoded = decode_percent(&rel)?;
        self.check_hidden_segments(&decoded)?;
        let canonical_root = std::fs::canonicalize(&self.config.root).map_err(|_err| {
            DomainError::new(
                ErrorKind::NotFound,
                "STATIC_ROOT_NOT_FOUND",
                "static root directory does not exist",
            )
        })?;
        let candidates = encoding::negotiate_encodings(header_value(headers, "accept-encoding"));
        let resolved = match self.resolve_safe_path(&canonical_root, &decoded) {
            Ok(path) => path,
            Err(error) if error.kind() == ErrorKind::NotFound => {
                if let Some((variant_path, coding)) = self.resolve_missing_variant(&canonical_root, &decoded, &candidates) {
                    return self.serve_loaded_file(Path::new(&decoded), &variant_path, Some(coding), mode, headers);
                }
                // SPA fallback: only a genuine miss reaches this arm;
                // hidden/traversal were rejected above and oversize
                // surfaces later from serve_loaded_file.
                if self.config.fallback == StaticFallbackPolicy::SpaIndex {
                    let index_name = self.config.index_names.first().map_or("index.html", String::as_str);
                    if let Ok(index_path) = self.resolve_safe_path(&canonical_root, index_name) {
                        return self.serve_loaded_file(Path::new(index_name), &index_path, None, mode, headers);
                    }
                }
                return Err(error);
            }
            Err(error) => return Err(error),
        };
        let original_meta = std::fs::metadata(&resolved).ok();
        if let Some(meta) = &original_meta
            && meta.is_dir()
        {
            let base = format!("{}/", path_only.trim_end_matches('/'));
            return listing::browse_listing(&resolved, mode, &self.config.cache_control, &base);
        }
        let variant = candidates
            .iter()
            .find_map(|coding| self.resolve_variant(&canonical_root, &resolved, coding));
        let (file_path, coding) = variant
            .as_ref()
            .map_or((resolved.as_path(), None), |(path, coding)| (path.as_path(), Some(*coding)));
        self.serve_loaded_file(&resolved, file_path, coding, mode, headers)
    }

    fn serve_loaded_file(
        &self,
        logical_path: &Path,
        file_path: &Path,
        content_encoding: Option<&'static str>,
        mode: RequestMode,
        headers: &BTreeMap<String, String>,
    ) -> Result<OperationOutput, DomainError> {
        let file_meta = std::fs::metadata(file_path).map_err(|_err| not_found("static file not found"))?;
        let file_len = usize::try_from(file_meta.len()).unwrap_or(usize::MAX);
        if file_len > self.config.max_file_bytes {
            return Err(file_too_large());
        }
        let bytes = std::fs::read(file_path).map_err(|_err| not_found("static file not readable"))?;
        let etag = compute_etag(&bytes);
        let content_type = content_type_for(logical_path);
        let content_disposition = self
            .config
            .download_attachment
            .then(|| listing::attachment_header(logical_path));
        let representation = FileRepresentation {
            bytes: &bytes,
            etag: &etag,
            last_modified: modified_seconds(&file_meta),
            content_type,
            cache_control: &self.config.cache_control,
            content_encoding,
            content_disposition: content_disposition.as_deref(),
            max_ranges: self.config.max_ranges,
        };
        Ok(response::build_file_response(&representation, mode, headers))
    }

    fn resolve_missing_variant(
        &self,
        canonical_root: &Path,
        decoded_rel: &str,
        candidates: &[&'static str],
    ) -> Option<(PathBuf, &'static str)> {
        let rel_path = validate_relative_path(decoded_rel).ok()?;
        for coding in candidates {
            let (extension, header) = match *coding {
                "br" => (".br", "br"),
                "gzip" => (".gz", "gzip"),
                "zstd" => (".zst", "zstd"),
                _ => continue,
            };
            let mut candidate_os = canonical_root.join(rel_path).into_os_string();
            candidate_os.push(extension);
            let Ok(canonical) = std::fs::canonicalize(PathBuf::from(candidate_os)) else {
                continue;
            };
            if !canonical.starts_with(canonical_root)
                || !self.config.hidden_path_policy.allows_relative_path(canonical_root, &canonical)
            {
                continue;
            }
            if std::fs::metadata(&canonical).is_ok_and(|meta| meta.is_file()) {
                return Some((canonical, header));
            }
        }
        None
    }

    fn resolve_variant(
        &self,
        canonical_root: &Path,
        resolved: &Path,
        coding: &str,
    ) -> Option<(PathBuf, &'static str)> {
        let (extension, header) = match coding {
            "br" => (".br", "br"),
            "gzip" => (".gz", "gzip"),
            "zstd" => (".zst", "zstd"),
            _ => return None,
        };
        let mut candidate_os = resolved.as_os_str().to_os_string();
        candidate_os.push(extension);
        let canonical = std::fs::canonicalize(PathBuf::from(candidate_os)).ok()?;
        if !canonical.starts_with(canonical_root)
            || !self
                .config
                .hidden_path_policy
                .allows_relative_path(canonical_root, &canonical)
        {
            return None;
        }
        let meta = std::fs::metadata(&canonical).ok()?;
        if !meta.is_file() {
            return None;
        }
        Some((canonical, header))
    }

    fn check_hidden_segments(&self, decoded_rel: &str) -> Result<(), DomainError> {
        if !self.config.hidden_path_policy.allows_decoded_path(decoded_rel) {
            return Err(not_found("static file not found"));
        }
        Ok(())
    }

    fn strip_prefix(&self, path: &str) -> Result<String, DomainError> {
        if self.config.url_prefix.is_empty() {
            return Ok(String::from(path.trim_start_matches('/')));
        }
        if path == self.config.url_prefix {
            return Ok(String::new());
        }
        let with_slash = format!("{}/", self.config.url_prefix);
        path.strip_prefix(&with_slash)
            .map(String::from)
            .ok_or_else(|| not_found("request path is outside configured static prefix"))
    }

    fn resolve_safe_path(&self, canonical_root: &Path, decoded_rel: &str) -> Result<PathBuf, DomainError> {
        let rel_path = validate_relative_path(decoded_rel)?;
        let mut candidate = canonical_root.join(rel_path);
        if candidate.is_dir() {
            let mut index_candidate = None;
            for name in &self.config.index_names {
                let attempt = candidate.join(name);
                if attempt.is_file() {
                    index_candidate = Some(attempt);
                    break;
                }
            }
            if let Some(attempt) = index_candidate {
                candidate = attempt;
            } else if !self.config.browse {
                return Err(not_found("directory listing is disabled"));
            }
        }
        let canonical_file = std::fs::canonicalize(&candidate).map_err(|_err| not_found("static file not found"))?;
        if !canonical_file.starts_with(canonical_root) {
            return Err(traversal_error());
        }
        if !self
            .config
            .hidden_path_policy
            .allows_relative_path(canonical_root, &canonical_file)
        {
            return Err(not_found("static file not found"));
        }
        Ok(canonical_file)
    }
}

impl OperationInvoker for StaticFilesInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            let (method, path) = call
                .operation
                .split_once(' ')
                .unwrap_or(("GET", call.operation.as_str()));
            let mut headers = BTreeMap::new();
            for (k, v) in &call.metadata {
                if let Some(hdr) = k.strip_prefix("http.header.") {
                    headers.insert(String::from(hdr), v.clone());
                }
            }
            self.serve_request(method, path, &headers)
        })
    }
}

fn validate_relative_path(decoded_rel: &str) -> Result<&Path, DomainError> {
    if decoded_rel.contains('\0') || decoded_rel.contains('\\') {
        return Err(traversal_error());
    }
    let rel_path = Path::new(decoded_rel);
    for component in rel_path.components() {
        match component {
            Component::Normal(_) | Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(traversal_error());
            }
        }
    }
    Ok(rel_path)
}

fn not_found(message: &'static str) -> DomainError {
    DomainError::new(ErrorKind::NotFound, "STATIC_NOT_FOUND", message)
}

fn file_too_large() -> DomainError {
    DomainError::new(
        ErrorKind::InvalidInput,
        "STATIC_FILE_TOO_LARGE",
        "static file exceeds max_file_bytes",
    )
}

fn traversal_error() -> DomainError {
    DomainError::new(
        ErrorKind::Forbidden,
        "STATIC_PATH_TRAVERSAL",
        "path traversal is forbidden",
    )
}

fn header_value<'a>(headers: &'a BTreeMap<String, String>, target: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(target))
        .map(|(_, value)| value.as_str())
}

fn modified_seconds(meta: &std::fs::Metadata) -> Option<u64> {
    let modified = meta.modified().ok()?.duration_since(UNIX_EPOCH).ok()?;
    let seconds = modified.as_secs();
    (seconds < 253_402_300_800).then_some(seconds)
}

fn decode_percent(input: &str) -> Result<String, DomainError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len() {
                return Err(traversal_error());
            }
            let high = hex_val(bytes[index + 1]).ok_or_else(traversal_error)?;
            let low = hex_val(bytes[index + 2]).ok_or_else(traversal_error)?;
            let decoded = (high << 4) | low;
            if decoded == 0 {
                return Err(traversal_error());
            }
            out.push(decoded);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(out).map_err(|_err| traversal_error())
}

const fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn compute_etag(bytes: &[u8]) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("\"{hash:x}\"")
}

fn content_type_for(path: &Path) -> &'static str {
    match path.extension().and_then(|ext| ext.to_str()) {
        Some("html" | "htm") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("js" | "mjs") => "application/javascript; charset=utf-8",
        Some("json") => "application/json",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("txt") => "text/plain; charset=utf-8",
        Some("wasm") => "application/wasm",
        Some("ico") => "image/x-icon",
        _ => "application/octet-stream",
    }
}
