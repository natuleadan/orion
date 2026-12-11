//! Bounded streaming upload spool with `Memory` and `Disk` backends.
//!
//! [`UploadSpool`] accumulates untrusted request bytes under a hard cap and
//! spills to a unique temporary file when configured. A `TempGuard` removes
//! that file on every exit path, including an `UnexpectedEof` condition and a
//! failed publish.

use core::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::RestError;

/// Default point where `Auto` mode moves bytes to disk.
pub const DEFAULT_SPILL_THRESHOLD: u64 = 64 * 1024;

static SPOOL_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Backend selection for an [`UploadSpool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum BodyStorageMode {
    /// Start in memory, then spill past the threshold.
    #[default]
    Auto,
    /// Keep every byte in the in-memory buffer.
    Memory,
    /// Write every byte to a temporary file from the start.
    Disk,
}

/// Snapshot of where an [`UploadSpool`] currently holds its bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SpoolStorage {
    /// Bytes live in the memory buffer.
    Memory {
        /// Number of accepted bytes.
        bytes: u64,
    },
    /// Bytes live in a temporary file.
    Disk {
        /// Number of accepted bytes.
        bytes: u64,
    },
}

/// Failures raised while spooling an upload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SpoolError {
    /// The stream ended before the declared length arrived.
    UnexpectedEof {
        /// Declared byte length.
        expected: u64,
        /// Byte length actually received.
        received: u64,
    },
    /// A chunk would push the payload past its cap.
    LimitExceeded {
        /// Configured byte cap.
        limit: u64,
    },
    /// A storage operation failed.
    Io,
    /// Publishing the payload to its destination failed.
    Publish,
}

impl fmt::Display for SpoolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedEof { expected, received } => write!(
                f,
                "unexpected end of stream: expected {expected} bytes, received {received}"
            ),
            Self::LimitExceeded { limit } => write!(f, "upload exceeds byte cap of {limit}"),
            Self::Io => write!(f, "upload storage failure"),
            Self::Publish => write!(f, "upload publish failure"),
        }
    }
}

impl std::error::Error for SpoolError {}

impl From<SpoolError> for RestError {
    fn from(value: SpoolError) -> Self {
        match value {
            SpoolError::UnexpectedEof { .. } => Self::BadRequest("incomplete upload"),
            SpoolError::LimitExceeded { .. } => Self::PayloadLimitExceeded,
            SpoolError::Io | SpoolError::Publish => Self::ServiceUnavailable,
        }
    }
}

/// Best-effort removal of one unique temporary file.
#[derive(Debug)]
struct TempGuard {
    path: PathBuf,
}

impl TempGuard {
    /// Creates a fresh file with `create_new`, retrying on name collisions.
    fn create() -> Result<(File, Self), SpoolError> {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        let process = u64::from(std::process::id());
        for _ in 0..64 {
            let sequence = SPOOL_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("orion-upload-{process}-{stamp}-{sequence}.tmp"));
            match OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(file) => return Ok((file, Self { path })),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(_) => return Err(SpoolError::Io),
            }
        }
        Err(SpoolError::Io)
    }
}

impl Drop for TempGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Borrowed temporary file and its removal guard.
#[derive(Debug)]
struct DiskSink {
    file: File,
    guard: TempGuard,
}

/// Bounded streaming accumulator with a spillable temporary file.
///
/// # Examples
///
/// ```
/// # use orion_transport_rest::server::upload::{BodyStorageMode, SpoolError, UploadSpool};
/// let mut spool = UploadSpool::new(BodyStorageMode::Memory, 1024)?;
/// spool.push(b"orion")?;
/// let len = spool.finish(5)?.len();
/// assert_eq!(len, 5);
/// # Ok::<(), SpoolError>(())
/// ```
#[derive(Debug)]
pub struct UploadSpool {
    mode: BodyStorageMode,
    limit: u64,
    threshold: u64,
    len: u64,
    memory: Vec<u8>,
    disk: Option<DiskSink>,
}

impl UploadSpool {
    /// Creates a spool using [`DEFAULT_SPILL_THRESHOLD`].
    ///
    /// # Errors
    ///
    /// Returns [`SpoolError::Io`] if `Disk` mode cannot create a unique file.
    pub fn new(mode: BodyStorageMode, limit: u64) -> Result<Self, SpoolError> {
        Self::with_threshold(mode, limit, DEFAULT_SPILL_THRESHOLD)
    }

    /// Creates a spool with an explicit spill threshold.
    ///
    /// # Errors
    ///
    /// Returns [`SpoolError::Io`] if `Disk` mode cannot create a unique file.
    pub fn with_threshold(
        mode: BodyStorageMode,
        limit: u64,
        threshold: u64,
    ) -> Result<Self, SpoolError> {
        let disk = match mode {
            BodyStorageMode::Disk => Some(Self::open_disk()?),
            BodyStorageMode::Auto | BodyStorageMode::Memory => None,
        };
        Ok(Self {
            mode,
            limit,
            threshold,
            len: 0,
            memory: Vec::new(),
            disk,
        })
    }

    fn open_disk() -> Result<DiskSink, SpoolError> {
        let (file, guard) = TempGuard::create()?;
        Ok(DiskSink { file, guard })
    }

    /// Appends one chunk, enforcing the cap before any bytes are stored.
    ///
    /// # Errors
    ///
    /// Returns [`SpoolError::LimitExceeded`] past the cap or [`SpoolError::Io`]
    /// when a spill or file write fails.
    pub fn push(&mut self, chunk: &[u8]) -> Result<(), SpoolError> {
        let incoming = u64::try_from(chunk.len())
            .map_err(|_error| SpoolError::LimitExceeded { limit: self.limit })?;
        let next = self
            .len
            .checked_add(incoming)
            .ok_or(SpoolError::LimitExceeded { limit: self.limit })?;
        if next > self.limit {
            return Err(SpoolError::LimitExceeded { limit: self.limit });
        }
        if self.disk.is_none() && self.mode == BodyStorageMode::Disk {
            self.disk = Some(Self::open_disk()?);
        }
        if self.disk.is_none() && self.mode == BodyStorageMode::Auto && next > self.threshold {
            self.disk = Some(Self::open_disk()?);
            let pending = std::mem::take(&mut self.memory);
            self.write_disk(&pending)?;
        }
        if let Some(sink) = self.disk.as_mut() {
            sink.file.write_all(chunk).map_err(|_error| SpoolError::Io)?;
        } else {
            self.memory.extend_from_slice(chunk);
        }
        self.len = next;
        Ok(())
    }

    fn write_disk(&mut self, bytes: &[u8]) -> Result<(), SpoolError> {
        let sink = self.disk.as_mut().ok_or(SpoolError::Io)?;
        sink.file.write_all(bytes).map_err(|_error| SpoolError::Io)
    }

    /// Returns the number of accepted bytes.
    #[must_use]
    pub const fn len(&self) -> u64 {
        self.len
    }

    /// Returns `true` when no bytes were accepted.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the configured backend selection.
    #[must_use]
    pub const fn mode(&self) -> BodyStorageMode {
        self.mode
    }

    /// Returns the active storage backend and its byte count.
    #[must_use]
    pub const fn storage(&self) -> SpoolStorage {
        if self.disk.is_some() {
            SpoolStorage::Disk { bytes: self.len }
        } else {
            SpoolStorage::Memory { bytes: self.len }
        }
    }

    /// Returns the temporary file path when a disk backend is active.
    #[must_use]
    pub fn path(&self) -> Option<&Path> {
        self.disk.as_ref().map(|sink| sink.guard.path.as_path())
    }

    /// Reads all spooled bytes back into memory (`Memory` clone or disk file read).
    ///
    /// # Errors
    ///
    /// Returns [`SpoolError::Io`] when reading the temporary disk file fails.
    pub fn read_all(&self) -> Result<Vec<u8>, SpoolError> {
        if let Some(path) = self.path() {
            return std::fs::read(path).map_err(|_error| SpoolError::Io);
        }
        Ok(self.memory.clone())
    }

    /// Reads at most the first `max` spooled bytes (sniffing prefix).
    ///
    /// # Errors
    /// Returns [`SpoolError::Io`] when reading the temporary disk file fails.
    pub fn read_prefix(&self, max: usize) -> Result<Vec<u8>, SpoolError> {
        if let Some(path) = self.path() {
            let file = File::open(path).map_err(|_error| SpoolError::Io)?;
            let mut buf = Vec::with_capacity(max.min(512));
            file.take(u64::try_from(max).unwrap_or(u64::MAX)).read_to_end(&mut buf).map_err(|_error| SpoolError::Io)?;
            return Ok(buf);
        }
        Ok(self.memory.iter().take(max).copied().collect())
    }

    fn validate_eof(&self, expected: u64) -> Result<(), SpoolError> {
        if self.len == expected {
            Ok(())
        } else {
            Err(SpoolError::UnexpectedEof { expected, received: self.len })
        }
    }

    /// Validates the declared length and returns the spool on success.
    ///
    /// On mismatch the spool is dropped, so any temporary file is removed.
    ///
    /// # Errors
    ///
    /// Returns [`SpoolError::UnexpectedEof`] when the stream is incomplete.
    pub fn finish(self, expected: u64) -> Result<Self, SpoolError> {
        self.validate_eof(expected)?;
        Ok(self)
    }

    /// Publishes the payload to `dest`, then removes any temporary file.
    ///
    /// # Errors
    ///
    /// Returns [`SpoolError::UnexpectedEof`] on a short stream,
    /// [`SpoolError::Io`] when the temporary source cannot be reopened, or
    /// [`SpoolError::Publish`] when the destination cannot be written.
    pub fn publish(self, dest: impl AsRef<Path>, expected: u64) -> Result<u64, SpoolError> {
        self.validate_eof(expected)?;
        let destination = dest.as_ref();
        let mut output = File::create(destination).map_err(|_error| SpoolError::Publish)?;
        if let Some(sink) = self.disk.as_ref() {
            let mut source = File::open(&sink.guard.path).map_err(|_error| SpoolError::Io)?;
            io::copy(&mut source, &mut output).map_err(|_error| SpoolError::Publish)?;
        } else {
            output
                .write_all(&self.memory)
                .map_err(|_error| SpoolError::Publish)?;
        }
        output.flush().map_err(|_error| SpoolError::Publish)?;
        Ok(self.len)
    }

    /// Discards the payload and returns the number of bytes accepted.
    #[must_use]
    pub fn discard(self) -> u64 {
        self.len
    }
}

#[cfg(test)]
mod tests {
    use super::{SpoolError, BodyStorageMode, SpoolStorage, UploadSpool};
    use std::path::{Path, PathBuf};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn destination(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        std::env::temp_dir().join(format!("orion-e120-{label}-{nanos}.bin"))
    }

    fn bytes_at(path: &Path) -> Vec<u8> {
        std::fs::read(path).expect("read published bytes")
    }

    #[test]
    fn memory_mode_publishes_the_exact_payload() {
        let target = destination("memory");
        let mut spool = UploadSpool::new(BodyStorageMode::Memory, 1024).expect("spool");
        spool.push(b"orion-").expect("first chunk");
        spool.push(b"stream").expect("second chunk");
        assert_eq!(
            spool.storage(),
            SpoolStorage::Memory { bytes: 12 },
            "memory snapshot"
        );
        assert!(spool.path().is_none(), "memory mode has no temp file");
        let written = spool.publish(&target, 12).expect("publish");
        assert_eq!(written, 12, "published length");
        assert_eq!(
            bytes_at(&target),
            b"orion-stream".to_vec(),
            "round-tripped bytes"
        );
        let _ = std::fs::remove_file(&target);
    }

    #[test]
    fn disk_mode_uses_unique_temporary_files_and_cleans_up() {
        let first = UploadSpool::new(BodyStorageMode::Disk, 1024).expect("first spool");
        let second = UploadSpool::new(BodyStorageMode::Disk, 1024).expect("second spool");
        let first_path = first.path().expect("first path").to_path_buf();
        let second_path = second.path().expect("second path").to_path_buf();
        assert_ne!(first_path, second_path, "temporary files are unique");
        assert!(first_path.exists(), "first temp file exists while spooling");
        assert!(second_path.exists(), "second temp file exists while spooling");

        let mut first = first;
        first.push(b"disk-payload").expect("push");
        assert_eq!(
            first.storage(),
            SpoolStorage::Disk { bytes: 12 },
            "disk snapshot"
        );
        let target = destination("disk");
        first.publish(&target, 12).expect("publish");
        assert_eq!(
            bytes_at(&target),
            b"disk-payload".to_vec(),
            "round-tripped bytes"
        );
        assert!(!first_path.exists(), "temp file removed after publish");
        drop(second);
        assert!(!second_path.exists(), "temp file removed on drop");
        let _ = std::fs::remove_file(&target);
    }

    #[test]
    fn auto_mode_spills_at_the_configured_threshold() {
        let mut spool = UploadSpool::with_threshold(BodyStorageMode::Auto, 1024, 4).expect("spool");
        spool.push(b"abc").expect("memory chunk");
        assert_eq!(
            spool.storage(),
            SpoolStorage::Memory { bytes: 3 },
            "below threshold stays in memory"
        );
        assert!(spool.path().is_none(), "no temp file below threshold");
        spool.push(b"defgh").expect("spill chunk");
        let spilled = spool.path().expect("spilled path").to_path_buf();
        assert!(spilled.exists(), "spill file exists");
        let target = destination("auto");
        spool.publish(&target, 8).expect("publish");
        assert_eq!(
            bytes_at(&target),
            b"abcdefgh".to_vec(),
            "spill round-trip"
        );
        assert!(!spilled.exists(), "spill file removed after publish");
        let _ = std::fs::remove_file(&target);
    }

    #[test]
    fn unexpected_eof_removes_the_temporary_file() {
        let mut spool = UploadSpool::new(BodyStorageMode::Disk, 1024).expect("spool");
        let path = spool.path().expect("path").to_path_buf();
        spool.push(b"short").expect("push");
        let error = spool.finish(10).expect_err("incomplete upload");
        assert_eq!(
            error,
            SpoolError::UnexpectedEof {
                expected: 10,
                received: 5
            },
            "declared length is enforced"
        );
        assert!(
            !path.exists(),
            "temp file removed on unexpected end of stream"
        );
    }

    #[test]
    fn publish_failure_removes_the_temporary_file() {
        let mut spool = UploadSpool::new(BodyStorageMode::Disk, 1024).expect("spool");
        let path = spool.path().expect("path").to_path_buf();
        spool.push(b"payload").expect("push");
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        let bad_destination = std::env::temp_dir()
            .join(format!("orion-e120-absent-{nanos}"))
            .join("missing.bin");
        assert_eq!(
            spool.publish(&bad_destination, 7),
            Err(SpoolError::Publish),
            "missing parent fails publish"
        );
        assert!(!path.exists(), "temp file removed on publish failure");
        assert!(!bad_destination.exists(), "no partial destination written");
    }

    #[test]
    fn byte_cap_rejects_oversized_chunks_without_mutating_length() {
        let mut spool = UploadSpool::new(BodyStorageMode::Memory, 4).expect("spool");
        spool.push(b"abc").expect("within cap");
        assert_eq!(
            spool.push(b"de"),
            Err(SpoolError::LimitExceeded { limit: 4 }),
            "cap is enforced"
        );
        assert_eq!(spool.len(), 3, "rejected chunk is not recorded");
        assert_eq!(spool.discard(), 3, "discard reports accepted bytes");
    }
}
