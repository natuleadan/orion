//! Incremental `O(1)`-RAM `multipart/form-data` parser with automatic `UploadSpool` spill-to-disk.

use std::io::Read;
use std::path::Path;

use crate::error::RestError;
use crate::multipart::{
    MultipartLimits, boundary_from, check_safe_upload_name, check_upload_extension,
    detect_mime_from_bytes, find_subslice,
};
use crate::multipart_header::{MAX_BOUNDARY_BYTES, parse_part_header_block};
use crate::server::upload::{SpoolError, BodyStorageMode, SpoolStorage, UploadSpool};

const READER_CHUNK_SIZE: usize = 8 * 1024;

/// One decoded multipart part backed by [`UploadSpool`] (`Memory` or `Disk`).
#[derive(Debug)]
pub struct SpooledMultipartPart {
    name: String,
    filename: Option<String>,
    content_type: Option<String>,
    spool: UploadSpool,
}

impl SpooledMultipartPart {
    /// Returns the field name from `Content-Disposition`.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the optional file name.
    #[must_use]
    pub fn filename(&self) -> Option<&str> {
        self.filename.as_deref()
    }

    /// Returns the optional part content type.
    #[must_use]
    pub fn content_type(&self) -> Option<&str> {
        self.content_type.as_deref()
    }
    /// Returns the total byte length accepted into this part.
    #[must_use]
    pub const fn len(&self) -> u64 {
        self.spool.len()
    }

    /// Returns `true` when this part contains zero payload bytes.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.spool.is_empty()
    }

    /// Reports whether this part stayed in memory or spilled to a temporary disk file.
    #[must_use]
    pub const fn storage(&self) -> SpoolStorage {
        self.spool.storage()
    }

    /// Returns the temporary file path when this part spilled to disk.
    #[must_use]
    pub fn temp_path(&self) -> Option<&Path> {
        self.spool.path()
    }

    /// Reads the full spooled payload back into memory.
    ///
    /// # Errors
    /// Returns [`RestError::BadRequest`] if reading the temporary disk file fails.
    pub fn read_bytes(&self) -> Result<Vec<u8>, RestError> {
        self.spool
            .read_all()
            .map_err(|_err| RestError::BadRequest("failed to read spooled multipart part"))
    }

    /// Returns the safe upload filename, rejecting traversal-shaped names.
    ///
    /// The streaming parser stores the client-supplied name verbatim, so
    /// consumers that persist parts to disk must call this (or
    /// [`Self::validate_extensions`]) before using the name as a path.
    ///
    /// # Errors
    /// Returns [`RestError::BadRequest`] when the filename is missing,
    /// empty, or contains separators, `..`, controls, or bidi controls.
    pub fn validate_filename(&self) -> Result<&str, RestError> {
        let filename = self
            .filename
            .as_deref()
            .filter(|name| !name.is_empty())
            .ok_or(RestError::BadRequest("unsafe multipart filename"))?;
        check_safe_upload_name(filename)?;
        Ok(filename)
    }

    /// Validates the filename extension against `allowed` (file parts only).
    ///
    /// # Errors
    /// Returns [`RestError::BadRequest`] for unsafe filenames and
    /// [`RestError::UnsupportedMediaType`] for disallowed extensions.
    pub fn validate_extensions(&self, allowed: &[&str]) -> Result<(), RestError> {
        let filename = self.validate_filename()?;
        check_upload_extension(filename, allowed)
    }

    /// Sniffs the payload MIME type from leading magic bytes.
    ///
    /// # Errors
    /// Returns [`RestError::BadRequest`] if reading the spooled payload fails.
    pub fn detected_mime(&self) -> Result<&'static str, RestError> {
        // Sniffing needs only the leading bytes; never load a whole spooled
        // part back into memory for it (that would defeat spill-to-disk).
        let prefix = self
            .spool
            .read_prefix(512)
            .map_err(|_err| RestError::BadRequest("failed to read spooled multipart part"))?;
        Ok(detect_mime_from_bytes(&prefix))
    }

    /// Validates the payload against `allowed_mimes` by magic bytes (file parts only).
    ///
    /// Prevents extension spoofing on the streaming path (for example an
    /// executable payload renamed to `.png`).
    ///
    /// # Errors
    /// Returns [`RestError::UnsupportedMediaType`] when the detected type
    /// is not allowed, or [`RestError::BadRequest`] on spool read failure.
    pub fn validate_magic_mime(&self, allowed_mimes: &[&str]) -> Result<(), RestError> {
        let detected = self.detected_mime()?;
        if allowed_mimes.iter().any(|allowed| allowed.eq_ignore_ascii_case(detected)) {
            Ok(())
        } else {
            Err(RestError::UnsupportedMediaType)
        }
    }
}

#[derive(Debug)]
struct ActivePart {
    name: String,
    filename: Option<String>,
    content_type: Option<String>,
    spool: UploadSpool,
}

#[derive(Debug)]
enum ParseState {
    SeekInitialBoundary,
    AfterBoundary,
    ReadPartHeaders,
    StreamPartBody(ActivePart),
    Done,
    Failed,
}

/// Incremental `multipart/form-data` parser that spills file parts to disk above `spill_threshold`.
#[derive(Debug)]
pub struct StreamingMultipartParser {
    limits: MultipartLimits,
    spill_threshold: u64,
    delimiter: Vec<u8>,
    next_delimiter: Vec<u8>,
    buf: Vec<u8>,
    total_bytes: usize,
    file_count: usize,
    state: ParseState,
    parts: Vec<SpooledMultipartPart>,
}

fn map_spool_err(err: SpoolError) -> RestError {
    match err {
        SpoolError::LimitExceeded { .. } => RestError::PayloadLimitExceeded,
        _ => RestError::BadRequest("multipart spool write failed"),
    }
}

impl StreamingMultipartParser {
    /// Creates a new incremental parser for `content_type` and `limits`.
    ///
    /// # Errors
    /// Returns [`RestError::UnsupportedMediaType`] if `content_type` is not `multipart/form-data`,
    /// or [`RestError::BadRequest`] if the boundary parameter is missing/invalid.
    pub fn new(
        content_type: &str,
        limits: MultipartLimits,
        spill_threshold: u64,
    ) -> Result<Self, RestError> {
        let boundary = boundary_from(content_type)?;
        if boundary.is_empty() || boundary.len() > MAX_BOUNDARY_BYTES {
            return Err(RestError::BadRequest("invalid multipart boundary"));
        }
        let delimiter = format!("--{boundary}").into_bytes();
        let next_delimiter = format!("\r\n--{boundary}").into_bytes();
        Ok(Self {
            limits,
            spill_threshold,
            delimiter,
            next_delimiter,
            buf: Vec::new(),
            total_bytes: 0,
            file_count: 0,
            state: ParseState::SeekInitialBoundary,
            parts: Vec::new(),
        })
    }

    /// Feeds the next incoming chunk of body bytes into the parser.
    ///
    /// # Errors
    /// Returns [`RestError::PayloadLimitExceeded`] when any configured limit is breached,
    /// or [`RestError::BadRequest`] on malformed multipart framing.
    pub fn feed(&mut self, chunk: &[u8]) -> Result<(), RestError> {
        self.total_bytes = self
            .total_bytes
            .checked_add(chunk.len())
            .ok_or(RestError::PayloadLimitExceeded)?;
        if self.total_bytes > self.limits.max_total_bytes {
            return Err(RestError::PayloadLimitExceeded);
        }
        if matches!(self.state, ParseState::Done) {
            return Ok(());
        }
        if matches!(self.state, ParseState::Failed) {
            return Err(RestError::BadRequest("multipart parser previously failed"));
        }
        self.buf.extend_from_slice(chunk);
        self.advance()
    }

    /// Finalizes the stream and returns all parsed spooled parts.
    ///
    /// # Errors
    /// Returns [`RestError::BadRequest`] if the closing `--boundary--` was never received.
    pub fn finish(self) -> Result<Vec<SpooledMultipartPart>, RestError> {
        if matches!(self.state, ParseState::Done) {
            Ok(self.parts)
        } else {
            Err(RestError::BadRequest("incomplete multipart stream"))
        }
    }

    fn advance(&mut self) -> Result<(), RestError> {
        loop {
            let state = std::mem::replace(&mut self.state, ParseState::Failed);
            match state {
                ParseState::SeekInitialBoundary => {
                    if let Some(pos) = find_subslice(&self.buf, &self.delimiter) {
                        self.buf.drain(..pos + self.delimiter.len());
                        self.state = ParseState::AfterBoundary;
                    } else {
                        let keep = self.delimiter.len().saturating_sub(1);
                        if self.buf.len() > keep {
                            let drop_len = self.buf.len() - keep;
                            self.buf.drain(..drop_len);
                        }
                        self.state = ParseState::SeekInitialBoundary;
                        return Ok(());
                    }
                }
                ParseState::AfterBoundary => {
                    let padding = self.buf.iter().position(|byte| *byte != b' ' && *byte != b'\t').unwrap_or(self.buf.len());
                    self.buf.drain(..padding);
                    if self.buf.len() < 2 {
                        self.state = ParseState::AfterBoundary;
                        return Ok(());
                    }
                    if self.buf.starts_with(b"--") {
                        self.buf.clear();
                        self.state = ParseState::Done;
                        return Ok(());
                    }
                    if self.buf.starts_with(b"\r\n") {
                        self.buf.drain(..2);
                        self.state = ParseState::ReadPartHeaders;
                    } else {
                        return Err(RestError::BadRequest("invalid multipart boundary terminator"));
                    }
                }
                ParseState::ReadPartHeaders => {
                    let Some(split) = find_subslice(&self.buf, b"\r\n\r\n") else {
                        if self.buf.len() > self.limits.max_part_header_bytes {
                            return Err(RestError::PayloadLimitExceeded);
                        }
                        self.state = ParseState::ReadPartHeaders;
                        return Ok(());
                    };
                    if split > self.limits.max_part_header_bytes {
                        return Err(RestError::PayloadLimitExceeded);
                    }
                    let (name, filename, content_type) = parse_part_header_block(&self.buf[..split], &self.limits)?;
                    self.buf.drain(..split + 4);
                    let active = self.open_part(name, filename, content_type)?;
                    self.state = ParseState::StreamPartBody(active);
                }
                ParseState::StreamPartBody(mut active) => {
                    if let Some(pos) = find_subslice(&self.buf, &self.next_delimiter) {
                        if pos > 0 {
                            active.spool.push(&self.buf[..pos]).map_err(map_spool_err)?;
                        }
                        self.buf.drain(..pos + self.next_delimiter.len());
                        self.parts.push(SpooledMultipartPart {
                            name: active.name,
                            filename: active.filename,
                            content_type: active.content_type,
                            spool: active.spool,
                        });
                        self.state = ParseState::AfterBoundary;
                    } else {
                        let safe = self.buf.len().saturating_sub(self.next_delimiter.len() + 2);
                        if safe > 0 {
                            active.spool.push(&self.buf[..safe]).map_err(map_spool_err)?;
                            self.buf.drain(..safe);
                        }
                        self.state = ParseState::StreamPartBody(active);
                        return Ok(());
                    }
                }
                ParseState::Done => {
                    self.state = ParseState::Done;
                    return Ok(());
                }
                ParseState::Failed => {
                    return Err(RestError::BadRequest("multipart parser previously failed"));
                }
            }
        }
    }

    fn open_part(
        &mut self,
        name: String,
        filename: Option<String>,
        content_type: Option<String>,
    ) -> Result<ActivePart, RestError> {
        if self.parts.len() >= self.limits.max_parts {
            return Err(RestError::PayloadLimitExceeded);
        }
        let is_upload = filename.is_some();
        if is_upload {
            self.file_count += 1;
            if self.file_count > self.limits.max_files {
                return Err(RestError::PayloadLimitExceeded);
            }
        }
        let part_cap = if is_upload {
            self.limits.max_part_bytes.min(self.limits.max_file_bytes)
        } else {
            self.limits.max_part_bytes.min(self.limits.max_field_bytes)
        };
        let mode = if is_upload { BodyStorageMode::Auto } else { BodyStorageMode::Memory };
        let spool = UploadSpool::with_threshold(
            mode,
            u64::try_from(part_cap).unwrap_or(u64::MAX),
            self.spill_threshold,
        )
        .map_err(map_spool_err)?;
        Ok(ActivePart {
            name,
            filename,
            content_type,
            spool,
        })
    }
}

/// Streams a multipart `reader` in `8 KiB` chunks with automatic disk spilling above `spill_threshold`.
///
/// # Errors
/// Returns [`RestError::PayloadLimitExceeded`] when any configured limit is breached,
/// or [`RestError::BadRequest`] on I/O or malformed multipart framing errors.
pub fn parse_multipart_spooled_reader<R: Read>(
    mut reader: R,
    content_type: &str,
    limits: MultipartLimits,
    spill_threshold: u64,
) -> Result<Vec<SpooledMultipartPart>, RestError> {
    let mut parser = StreamingMultipartParser::new(content_type, limits, spill_threshold)?;
    let mut buf = [0u8; READER_CHUNK_SIZE];
    loop {
        let read = reader
            .read(&mut buf)
            .map_err(|_err| RestError::BadRequest("multipart stream read failed"))?;
        if read == 0 {
            break;
        }
        parser.feed(&buf[..read])?;
    }
    parser.finish()
}
