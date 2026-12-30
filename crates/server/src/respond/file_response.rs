//! Single builder behind every file download response.

#[cfg(feature = "rest")]
use std::collections::BTreeMap;

#[cfg(feature = "rest")]
use orion_contracts::{DomainError, ErrorKind, OperationOutput};

#[cfg(feature = "rest")]
use super::output;

/// Single builder behind every file download response: bytes in
/// memory, or a file confined under a root directory, with an
/// optional download-name override and disposition. The free
/// functions [`super::attachment_response`], [`super::file_response_in`], and
/// `serve_file_with` are constructors that delegate here, so header
/// emission (MIME detection, sanitized disposition and filename)
/// lives in exactly one place.
#[cfg(feature = "rest")]
#[derive(Debug)]
pub struct FileResponse {
    source: FileSource,
    download_name: Option<String>,
    inline: bool,
}

#[cfg(feature = "rest")]
#[derive(Debug)]
enum FileSource {
    Bytes(Vec<u8>),
    Confined { root: std::path::PathBuf, relative: std::path::PathBuf },
}

#[cfg(feature = "rest")]
impl FileResponse {
    /// Builds a response from in-memory bytes.
    #[must_use]
    pub fn bytes(bytes: Vec<u8>) -> Self {
        Self { source: FileSource::Bytes(bytes), download_name: None, inline: false }
    }

    /// Builds a response from a file confined under `root`
    /// (canonicalized); escapes outside the root are rejected.
    #[must_use]
    pub fn confined(root: std::path::PathBuf, relative: std::path::PathBuf) -> Self {
        Self { source: FileSource::Confined { root, relative }, download_name: None, inline: false }
    }

    /// Overrides the download name (rendered through the
    /// download-header sanitizer); defaults to the file basename.
    #[must_use]
    pub fn download_name(mut self, name: impl Into<String>) -> Self {
        self.download_name = Some(name.into());
        self
    }

    /// Serves the file inline instead of as an attachment.
    #[must_use]
    pub fn inline(mut self) -> Self {
        self.inline = true;
        self
    }

    /// Reads the source and emits the response.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Internal`] when the confined path cannot be
    /// read and [`ErrorKind::InvalidInput`] when it escapes the root.
    /// The in-memory source never fails.
    pub fn build(self) -> Result<OperationOutput, DomainError> {
        let (bytes, basename) = match self.source {
            FileSource::Bytes(bytes) => (bytes, String::from("download")),
            FileSource::Confined { root, relative } => read_confined(&root, &relative)?,
        };
        let filename = self.download_name.as_deref().unwrap_or(&basename);
        let mut metadata = BTreeMap::new();
        metadata.insert(String::from("content-type"), String::from(orion_transport_rest::multipart::sniff_mime(&bytes)));
        for (name, value) in orion_transport_rest::assets::safe_attachment_headers(filename) {
            let mut value = value;
            if self.inline && name.eq_ignore_ascii_case("content-disposition") {
                value = value.replacen("attachment;", "inline;", 1);
            }
            metadata.insert(String::from(name), value);
        }
        Ok(output(200, bytes, metadata))
    }
}

/// Resolves a root-confined file to its bytes and basename.
#[cfg(feature = "rest")]
fn read_confined(root: &std::path::Path, relative: &std::path::Path) -> Result<(Vec<u8>, String), DomainError> {
    let root_canon = root.canonicalize().map_err(|e| {
        DomainError::with_owned_message(ErrorKind::Internal, "SEND_FILE_READ", format!("cannot canonicalize root: {e}"))
    })?;
    let joined = root_canon.join(relative);
    let canon = joined.canonicalize().map_err(|_e| {
        DomainError::with_owned_message(ErrorKind::Internal, "SEND_FILE_READ", format!("cannot read file: {}", joined.display()))
    })?;
    if !canon.starts_with(&root_canon) {
        return Err(DomainError::new(ErrorKind::InvalidInput, "SEND_FILE_ESCAPE", "file path escapes the configured root"));
    }
    let bytes = read_regular_file(&canon).ok_or_else(|| {
        DomainError::with_owned_message(ErrorKind::Internal, "SEND_FILE_READ", format!("cannot read file: {}", canon.display()))
    })?;
    let basename = canon.file_name().map_or_else(|| String::from("download"), |name| name.to_string_lossy().into_owned());
    Ok((bytes, basename))
}


/// Opens `path` once and reads it only when the open handle is a regular file.
#[cfg(feature = "rest")]
fn read_regular_file(path: &std::path::Path) -> Option<Vec<u8>> {
    use std::io::Read as _;
    let pre_meta = std::fs::metadata(path).ok()?;
    if !pre_meta.is_file() {
        return None;
    }
    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt as _;
        #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "netbsd", target_os = "openbsd"))]
        const O_NONBLOCK: i32 = 0x0004;
        #[cfg(not(any(target_os = "macos", target_os = "freebsd", target_os = "netbsd", target_os = "openbsd")))]
        const O_NONBLOCK: i32 = 0x0800;
        std::fs::OpenOptions::new().read(true).custom_flags(O_NONBLOCK).open(path).ok()?
    };
    #[cfg(not(unix))]
    let mut file = std::fs::File::open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if pre_meta.dev() != meta.dev() || pre_meta.ino() != meta.ino() {
            return None;
        }
    }
    let hint = usize::try_from(meta.len()).unwrap_or(0);
    let mut bytes = Vec::with_capacity(hint);
    file.read_to_end(&mut bytes).ok()?;
    Some(bytes)
}

/// Reads a regular file at `path` into an attachment response
/// (status `200`); the file is read fully into memory. Prefer
/// [`super::file_response_in`] when the caller supplies an untrusted
/// relative name.
///
/// # Errors
///
/// Returns [`ErrorKind::Internal`] when the file cannot be read.
#[cfg(feature = "rest")]
pub fn file_response(path: &std::path::Path) -> Result<OperationOutput, DomainError> {
    let bytes = read_regular_file(path).ok_or_else(|| {
        DomainError::with_owned_message(ErrorKind::Internal, "SEND_FILE_READ", format!("cannot read file: {}", path.display()))
    })?;
    let filename = path.file_name().map_or_else(|| String::from("download"), |name| name.to_string_lossy().into_owned());
    FileResponse::bytes(bytes).download_name(filename).build()
}

/// Alias of [`file_response`] kept for callers of the older name.
///
/// # Errors
///
/// Returns [`ErrorKind::Internal`] when the file cannot be read.
#[cfg(feature = "rest")]
pub fn send_file(path: &std::path::Path) -> Result<OperationOutput, DomainError> {
    file_response(path)
}

/// Alias of [`super::file_response_in`] kept for callers of the older name.
///
/// # Errors
///
/// Returns [`ErrorKind::Internal`] when the confined path cannot be
/// read and [`ErrorKind::InvalidInput`] when it escapes the root.
#[cfg(feature = "rest")]
pub fn send_file_in(root: &std::path::Path, relative: &std::path::Path) -> Result<OperationOutput, DomainError> {
    super::file_response_in(root, relative)
}
