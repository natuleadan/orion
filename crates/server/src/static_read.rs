//! Single-handle regular-file reads for confined static serving.

use std::fs::File;
use std::io::Read as _;
use std::path::Path;

/// Outcome of a capped regular-file read.
pub(super) enum CappedRead {
    /// File bytes and metadata taken from the same open handle.
    Ready((Vec<u8>, std::fs::Metadata)),
    /// The regular file exceeds the configured byte cap.
    TooLarge,
    /// Missing, unreadable, or not a regular file.
    Unavailable,
}

#[cfg(unix)]
fn open_nonblocking(path: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "netbsd", target_os = "openbsd"))]
    const O_NONBLOCK: i32 = 0x0004;
    #[cfg(not(any(target_os = "macos", target_os = "freebsd", target_os = "netbsd", target_os = "openbsd")))]
    const O_NONBLOCK: i32 = 0x0800;
    std::fs::OpenOptions::new().read(true).custom_flags(O_NONBLOCK).open(path)
}

#[cfg(not(unix))]
fn open_nonblocking(path: &Path) -> std::io::Result<File> {
    File::open(path)
}

/// Opens `path` once, requires a regular file on that handle, and reads at
/// most `max_bytes` bytes, so devices and pipes can never be drained.
pub(super) fn read_regular_capped(path: &Path, max_bytes: usize) -> CappedRead {
    let Ok(pre_meta) = std::fs::metadata(path) else {
        return CappedRead::Unavailable;
    };
    if !pre_meta.is_file() {
        return CappedRead::Unavailable;
    }
    let Ok(file) = open_nonblocking(path) else {
        return CappedRead::Unavailable;
    };
    let Ok(meta) = file.metadata() else {
        return CappedRead::Unavailable;
    };
    if !meta.is_file() {
        return CappedRead::Unavailable;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if pre_meta.dev() != meta.dev() || pre_meta.ino() != meta.ino() {
            return CappedRead::Unavailable;
        }
    }
    let cap = u64::try_from(max_bytes).unwrap_or(u64::MAX).saturating_add(1);
    let hint = usize::try_from(meta.len()).unwrap_or(max_bytes).min(max_bytes);
    let mut bytes = Vec::with_capacity(hint);
    if (&file).take(cap).read_to_end(&mut bytes).is_err() {
        return CappedRead::Unavailable;
    }
    if bytes.len() > max_bytes {
        return CappedRead::TooLarge;
    }
    CappedRead::Ready((bytes, meta))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{CappedRead, read_regular_capped};

    fn scratch(label: &str) -> std::path::PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let unique = SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("orion-read-{label}-{}-{unique}", std::process::id()))
    }

    #[test]
    fn regular_file_reads_within_cap_and_rejects_over_cap() {
        let path = scratch("regular");
        std::fs::write(&path, b"abc").expect("seed file");
        match read_regular_capped(&path, 3) {
            CappedRead::Ready((bytes, meta)) => {
                assert_eq!(bytes, b"abc");
                assert!(meta.is_file());
            }
            _ => panic!("within cap must read ready"),
        }
        assert!(matches!(read_regular_capped(&path, 2), CappedRead::TooLarge));
        let _ = std::fs::remove_file(&path);
    }

    #[cfg(unix)]
    #[test]
    fn fifo_is_unavailable_without_blocking() {
        let path = scratch("fifo");
        let _ = std::fs::remove_file(&path);
        let status = std::process::Command::new("mkfifo").arg(&path).status().expect("mkfifo runs");
        assert!(status.success(), "mkfifo fixture");
        assert!(matches!(read_regular_capped(&path, 8), CappedRead::Unavailable));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn directory_and_missing_paths_are_unavailable() {
        let dir = scratch("dir");
        std::fs::create_dir_all(&dir).expect("seed dir");
        assert!(matches!(read_regular_capped(&dir, 8), CappedRead::Unavailable));
        assert!(matches!(read_regular_capped(&dir.join("absent"), 8), CappedRead::Unavailable));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
