//! Opt-in static file serving adapter over [`orion_transport_rest`] `ETag` and byte-range primitives.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use orion_contracts::{
    BoxFuture, CallContext, DomainError, ErrorKind, OperationCall, OperationInvoker,
    OperationOutput,
};
use orion_transport_rest::range::{range_response, unsatisfiable_range_response};

#[path = "static_listing.rs"]
mod listing;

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

    /// Sets the maximum file size served in bytes (default `8 MiB`).
    #[must_use]
    pub const fn with_max_file_bytes(mut self, max_file_bytes: usize) -> Self {
        self.max_file_bytes = if max_file_bytes == 0 {
            1
        } else {
            max_file_bytes
        };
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

    /// Serves one static file request with path-traversal protection, `ETag`/`304`, and `Range`/`206`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] with `MethodNotAllowed`, `Forbidden`, `NotFound`, or `Validation`.
    pub fn serve_request(
        &self,
        method: &str,
        raw_path: &str,
        headers: &BTreeMap<String, String>,
    ) -> Result<OperationOutput, DomainError> {
        let body_mode = if method.eq_ignore_ascii_case("GET") {
            BodyMode::Full
        } else if method.eq_ignore_ascii_case("HEAD") {
            BodyMode::HeadOnly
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
        let resolved = self.resolve_safe_path(&decoded)?;

        let meta = std::fs::metadata(&resolved).map_err(|_err| {
            DomainError::new(ErrorKind::NotFound, "STATIC_NOT_FOUND", "static file not found")
        })?;
        if meta.is_dir() {
            let base = format!("{}/", path_only.trim_end_matches('/'));
            return self.browse_listing(&resolved, body_mode, &base);
        }
        let file_len = usize::try_from(meta.len()).unwrap_or(usize::MAX);
        if file_len > self.config.max_file_bytes {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "STATIC_FILE_TOO_LARGE",
                "static file exceeds max_file_bytes",
            ));
        }
        let bytes = std::fs::read(&resolved).map_err(|_err| {
            DomainError::new(ErrorKind::NotFound, "STATIC_NOT_FOUND", "static file not readable")
        })?;

        let etag = compute_etag(&bytes);
        let content_type = content_type_for(&resolved);
        if header_value(headers, "if-none-match")
            .is_some_and(|val| val.trim() == etag || val.trim() == "*")
        {
            let mut out = OperationOutput {
                status: 304,
                payload: Vec::new(),
                metadata: BTreeMap::new(),
            };
            out.metadata.insert(String::from("etag"), etag);
            out.metadata
                .insert(String::from("cache-control"), self.config.cache_control.clone());
            return Ok(out);
        }

        if let Some(range_hdr) = header_value(headers, "range") {
            let mut out = build_range_output(
                &bytes,
                range_hdr,
                &etag,
                content_type,
                &self.config.cache_control,
                body_mode,
            );
            if self.config.download_attachment {
                out.metadata
                    .insert(String::from("content-disposition"), listing::attachment_header(&resolved));
            }
            return Ok(out);
        }

        let total_len = bytes.len().to_string();
        let payload = match body_mode {
            BodyMode::Full => bytes,
            BodyMode::HeadOnly => Vec::new(),
        };
        let mut out = OperationOutput {
            status: 200,
            payload,
            metadata: BTreeMap::new(),
        };
        out.metadata
            .insert(String::from("content-type"), String::from(content_type));
        out.metadata
            .insert(String::from("content-length"), total_len);
        out.metadata.insert(String::from("etag"), etag);
        out.metadata
            .insert(String::from("cache-control"), self.config.cache_control.clone());
        out.metadata
            .insert(String::from("accept-ranges"), String::from("bytes"));
        if self.config.download_attachment {
            out.metadata
                .insert(String::from("content-disposition"), listing::attachment_header(&resolved));
        }
        Ok(out)
    }

    fn browse_listing(&self, dir: &Path, body_mode: BodyMode, base: &str) -> Result<OperationOutput, DomainError> {
        listing::browse_listing(dir, body_mode, &self.config.cache_control, base)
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
            .ok_or_else(|| {
                DomainError::new(
                    ErrorKind::NotFound,
                    "STATIC_NOT_FOUND",
                    "request path is outside configured static prefix",
                )
            })
    }

    fn resolve_safe_path(&self, decoded_rel: &str) -> Result<PathBuf, DomainError> {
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
        let canonical_root = std::fs::canonicalize(&self.config.root).map_err(|_err| {
            DomainError::new(
                ErrorKind::NotFound,
                "STATIC_ROOT_NOT_FOUND",
                "static root directory does not exist",
            )
        })?;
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
                return Err(DomainError::new(
                    ErrorKind::NotFound,
                    "STATIC_NOT_FOUND",
                    "directory listing is disabled",
                ));
            }
        }
        let canonical_file = std::fs::canonicalize(&candidate).map_err(|_err| {
            DomainError::new(ErrorKind::NotFound, "STATIC_NOT_FOUND", "static file not found")
        })?;
        if !canonical_file.starts_with(&canonical_root) {
            return Err(traversal_error());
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
        .find(|(k, _)| k.eq_ignore_ascii_case(target))
        .map(|(_, v)| v.as_str())
}

fn decode_percent(input: &str) -> Result<String, DomainError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(traversal_error());
            }
            let hi = hex_val(bytes[i + 1]).ok_or_else(traversal_error)?;
            let lo = hex_val(bytes[i + 2]).ok_or_else(traversal_error)?;
            let decoded = (hi << 4) | lo;
            if decoded == 0 {
                return Err(traversal_error());
            }
            out.push(decoded);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_err| traversal_error())
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[derive(Clone, Copy)]
enum BodyMode {
    Full,
    HeadOnly,
}

fn build_range_output(
    bytes: &[u8],
    range_hdr: &str,
    etag: &str,
    content_type: &str,
    cache_control: &str,
    body_mode: BodyMode,
) -> OperationOutput {
    let total = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    let parsed = parse_single_byte_range(range_hdr, bytes.len());
    if let Some((start, end)) = parsed {
        let (status, range_headers) = range_response(
            u64::try_from(start).unwrap_or(u64::MAX),
            u64::try_from(end).unwrap_or(u64::MAX),
            total,
        );
        let slice = &bytes[start..=end];
        let len = slice.len().to_string();
        let payload = match body_mode {
            BodyMode::Full => slice.to_vec(),
            BodyMode::HeadOnly => Vec::new(),
        };
        let mut out = OperationOutput {
            status,
            payload,
            metadata: BTreeMap::new(),
        };
        out.metadata
            .insert(String::from("content-type"), String::from(content_type));
        out.metadata.insert(String::from("content-length"), len);
        out.metadata.insert(String::from("etag"), String::from(etag));
        out.metadata
            .insert(String::from("cache-control"), String::from(cache_control));
        for (k, v) in range_headers {
            out.metadata.insert(k.to_ascii_lowercase(), v);
        }
        return out;
    }
    let mut out = OperationOutput {
        status: 416,
        payload: Vec::new(),
        metadata: BTreeMap::new(),
    };
    for (k, v) in unsatisfiable_range_response(total) {
        out.metadata.insert(k.to_ascii_lowercase(), v);
    }
    out
}

fn parse_single_byte_range(header: &str, total: usize) -> Option<(usize, usize)> {
    if total == 0 {
        return None;
    }
    let spec = header.trim().strip_prefix("bytes=")?;
    if spec.contains(',') {
        return None;
    }
    let (start_s, end_s) = spec.split_once('-')?;
    if start_s.is_empty() {
        let suffix: usize = end_s.parse().ok()?;
        if suffix == 0 {
            return None;
        }
        let start = total.saturating_sub(suffix);
        return Some((start, total - 1));
    }
    let start: usize = start_s.parse().ok()?;
    if start >= total {
        return None;
    }
    let end = if end_s.is_empty() {
        total - 1
    } else {
        end_s.parse::<usize>().ok()?.min(total - 1)
    };
    (start <= end).then_some((start, end))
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
        _ => "application/octet-stream",
    }
}
