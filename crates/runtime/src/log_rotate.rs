//! Opt-in size-based rotating file `LogSink`.

use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use orion_contracts::LogSink;

use crate::RuntimeError;

/// Durability sync policy applied by [`RotatingFileLogSink`] on rotation and close.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum LogSyncMode {
    /// Flush user-space buffers only (default, lowest latency).
    #[default]
    Buffered,
    /// Call `File::sync_data` after flushing on rotation and close.
    DataSync,
    /// Call `File::sync_all` after flushing on rotation and close.
    FullSync,
}

struct RotateState {
    writer: Option<BufWriter<File>>,
    bytes_written: u64,
    closed: bool,
}

/// File-backed [`LogSink`] rotating logs when `max_bytes` is reached, retaining `max_backups`.
pub struct RotatingFileLogSink {
    base_path: PathBuf,
    max_bytes: u64,
    max_backups: usize,
    sync_mode: LogSyncMode,
    state: Mutex<RotateState>,
}

impl core::fmt::Debug for RotatingFileLogSink {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RotatingFileLogSink")
            .field("base_path", &self.base_path)
            .field("max_bytes", &self.max_bytes)
            .field("max_backups", &self.max_backups)
            .field("sync_mode", &self.sync_mode)
            .finish_non_exhaustive()
    }
}

fn open_regular_append(path: &Path) -> Result<File, RuntimeError> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err(RuntimeError::IoError);
    }
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|_e| RuntimeError::IoError)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let same_file = match (fs::symlink_metadata(path), file.metadata()) {
            (Ok(linked), Ok(opened)) => {
                !linked.file_type().is_symlink()
                    && linked.dev() == opened.dev()
                    && linked.ino() == opened.ino()
                    && opened.is_file()
            }
            _ => false,
        };
        if !same_file {
            return Err(RuntimeError::IoError);
        }
    }
    Ok(file)
}

impl RotatingFileLogSink {
    /// Opens or creates `base_path`, rotating once the file reaches `max_bytes` (minimum 256 bytes).
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::IoError`] if opening or inspecting `base_path` fails.
    pub fn new(
        base_path: impl AsRef<Path>,
        max_bytes: u64,
        max_backups: usize,
    ) -> Result<Self, RuntimeError> {
        let path = base_path.as_ref().to_path_buf();
        let file = open_regular_append(&path)?;
        let len = file.metadata().map_or(0, |m| m.len());
        Ok(Self {
            base_path: path,
            max_bytes: max_bytes.max(256),
            max_backups,
            sync_mode: LogSyncMode::Buffered,
            state: Mutex::new(RotateState {
                writer: Some(BufWriter::new(file)),
                bytes_written: len,
                closed: false,
            }),
        })
    }

    /// Configures the durability sync policy applied on rotation and close.
    #[must_use]
    pub const fn with_sync_mode(mut self, sync_mode: LogSyncMode) -> Self {
        self.sync_mode = sync_mode;
        self
    }

    fn sync_writer(&self, writer: &mut BufWriter<File>) {
        let _ = writer.flush();
        match self.sync_mode {
            LogSyncMode::Buffered => {}
            LogSyncMode::DataSync => {
                let _ = writer.get_ref().sync_data();
            }
            LogSyncMode::FullSync => {
                let _ = writer.get_ref().sync_all();
            }
        }
    }

    fn rotate_locked(&self, state: &mut RotateState) {
        if let Some(mut w) = state.writer.take() {
            self.sync_writer(&mut w);
        }
        if self.max_backups > 0 {
            for idx in (1..self.max_backups).rev() {
                let src = backup_path(&self.base_path, idx);
                let dst = backup_path(&self.base_path, idx + 1);
                if src.exists() {
                    let _ = fs::rename(&src, &dst);
                }
            }
            let first = backup_path(&self.base_path, 1);
            let _ = fs::rename(&self.base_path, &first);
        } else {
            let _ = fs::remove_file(&self.base_path);
        }
        if let Ok(file) = open_regular_append(&self.base_path) {
            state.writer = Some(BufWriter::new(file));
            state.bytes_written = 0;
        }
    }
}

impl LogSink for RotatingFileLogSink {
    fn emit(&self, line: &str) {
        let Ok(mut guard) = self.state.lock() else {
            return;
        };
        if guard.closed {
            return;
        }
        let line_len = u64::try_from(line.len().saturating_add(1)).unwrap_or(u64::MAX);
        if guard.bytes_written.saturating_add(line_len) > self.max_bytes {
            self.rotate_locked(&mut guard);
        }
        if let Some(ref mut w) = guard.writer
            && writeln!(w, "{line}").is_ok()
        {
            guard.bytes_written = guard.bytes_written.saturating_add(line_len);
        }
    }

    fn flush(&self) {
        if let Ok(mut guard) = self.state.lock()
            && let Some(ref mut w) = guard.writer
        {
            let _ = w.flush();
        }
    }

    fn close(&self) {
        if let Ok(mut guard) = self.state.lock() {
            if let Some(mut w) = guard.writer.take() {
                self.sync_writer(&mut w);
            }
            guard.closed = true;
        }
    }
}

fn backup_path(base: &Path, idx: usize) -> PathBuf {
    let mut os = base.as_os_str().to_os_string();
    os.push(format!(".{idx}"));
    PathBuf::from(os)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    use orion_contracts::LogSink;

    use super::{LogSyncMode, RotatingFileLogSink};

    #[test]
    fn rotating_log_sink_rotates_on_max_bytes_and_keeps_backups() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("orion-logrot-{nonce}"));
        fs::create_dir_all(&dir).expect("mkdir");
        let base = dir.join("app.log");

        let sink = RotatingFileLogSink::new(&base, 256, 2)
            .expect("sink")
            .with_sync_mode(LogSyncMode::DataSync);
        let line = "a".repeat(120);
        for _ in 0..4 {
            sink.emit(&line);
        }
        sink.flush();
        sink.close();

        assert!(base.exists());
        assert!(dir.join("app.log.1").exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
