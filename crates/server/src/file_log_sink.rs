//! Reference file sink writing log lines to daily files.
//!
//! Opt-in convenience for consumers that want a shipped file backend
//! instead of implementing their own `LogSink`: lines append to
//! `<dir>/YYYY-MM-DD.log` (UTC day), rotating when the day changes.
//! Writes are buffered; `flush` and `close` complete pending output.
//! I/O failures are swallowed best-effort so logging never fails the
//! request path, matching the `LogSink` contract.

use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use orion_contracts::LogSink;

struct FileState {
    day: String,
    writer: Option<BufWriter<File>>,
}

/// Reference sink appending lines to daily files under a directory.
///
/// # Examples
///
/// ```
/// use orion_server::file_log_sink::FileLogSink;
///
/// let sink = FileLogSink::new("/tmp/orion-logs");
/// assert!(format!("{sink:?}").contains("FileLogSink"));
/// ```
pub struct FileLogSink {
    dir: PathBuf,
    state: Mutex<FileState>,
}

impl FileLogSink {
    /// Creates a sink writing daily files under `dir` (created on first emit).
    #[must_use]
    pub fn new(dir: impl AsRef<Path>) -> Self {
        Self {
            dir: dir.as_ref().to_path_buf(),
            state: Mutex::new(FileState { day: String::new(), writer: None }),
        }
    }

    fn writer_for<'a>(state: &'a mut FileState, dir: &Path) -> Option<&'a mut BufWriter<File>> {
        let today = utc_today_string(SystemTime::now());
        if state.writer.is_none() || state.day != today {
            if let Some(mut prev) = state.writer.take() {
                let _ = prev.flush();
            }
            let _ = std::fs::create_dir_all(dir);
            let path = dir.join(format!("{today}.log"));
            if let Ok(meta) = std::fs::symlink_metadata(&path)
                && (meta.file_type().is_symlink() || !meta.is_file())
            {
                return None;
            }
            match OpenOptions::new().create(true).append(true).open(&path) {
                Ok(file) => {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::MetadataExt as _;
                        let same_file = match (std::fs::symlink_metadata(&path), file.metadata()) {
                            (Ok(linked), Ok(opened)) => {
                                linked.dev() == opened.dev() && linked.ino() == opened.ino() && opened.is_file()
                            }
                            _ => false,
                        };
                        if !same_file {
                            return None;
                        }
                    }
                    state.day = today;
                    state.writer = Some(BufWriter::new(file));
                }
                Err(_) => return None,
            }
        }
        state.writer.as_mut()
    }
}

impl LogSink for FileLogSink {
    fn emit(&self, line: &str) {
        if let Ok(mut state) = self.state.lock() && let Some(writer) = Self::writer_for(&mut state, &self.dir) {
            let _ = writeln!(writer, "{line}");
        }
    }

    fn flush(&self) {
        if let Ok(mut state) = self.state.lock() && let Some(writer) = state.writer.as_mut() {
            let _ = writer.flush();
        }
    }

    fn close(&self) {
        if let Ok(mut state) = self.state.lock() && let Some(mut writer) = state.writer.take() {
            let _ = writer.flush();
        }
    }
}

impl std::fmt::Debug for FileLogSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileLogSink").field("dir", &self.dir).finish_non_exhaustive()
    }
}

/// Formats the UTC calendar day (`YYYY-MM-DD`) of `instant`.
fn utc_today_string(instant: SystemTime) -> String {
    let seconds = instant.duration_since(UNIX_EPOCH).map_or(0, |duration| duration.as_secs());
    let (year, month, day) = civil_from_days(i64::try_from(seconds / 86_400).unwrap_or(0));
    format!("{year:04}-{month:02}-{day:02}")
}

/// Converts days since the unix epoch to a proleptic Gregorian date.
fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (
        if month <= 2 { year + 1 } else { year },
        u32::try_from(month).unwrap_or_default(),
        u32::try_from(day).unwrap_or_default(),
    )
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::SystemTime;

    use super::{FileLogSink, utc_today_string};
    use orion_contracts::LogSink;

    #[test]
    fn utc_day_matches_known_epochs() {
        use std::time::{Duration, UNIX_EPOCH};

        assert_eq!(utc_today_string(UNIX_EPOCH), "1970-01-01");
        assert_eq!(
            utc_today_string(UNIX_EPOCH + Duration::from_secs(1_700_000_000)),
            "2023-11-14"
        );
        assert_eq!(
            utc_today_string(UNIX_EPOCH + Duration::from_secs(1_709_164_800)),
            "2024-02-29"
        );
    }

    #[test]
    fn sink_appends_lines_to_todays_file_and_reopens_after_close() {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let unique = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("orion-filelog-test-{}-{unique}", std::process::id()));
        let sink = FileLogSink::new(&dir);
        sink.emit("first=1");
        sink.emit("second=2");
        sink.flush();
        sink.close();
        sink.emit("third=3");
        sink.close();

        let path = dir.join(format!("{}.log", utc_today_string(SystemTime::now())));
        let content = std::fs::read_to_string(&path).expect("daily file exists");
        assert_eq!(content, "first=1\nsecond=2\nthird=3\n", "close flushes and emit reopens appending");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn sink_refuses_to_follow_a_planted_symlink() {
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir().join(format!("orion-filelog-symlink-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let outside = dir.join("outside.txt");
        let link = dir.join(format!("{}.log", utc_today_string(SystemTime::now())));
        let _ = std::fs::remove_file(&link);
        symlink(&outside, &link).expect("plant symlink");
        let sink = FileLogSink::new(&dir);
        sink.emit("must-not-land-outside");
        sink.close();
        assert!(!outside.exists(), "symlink target must stay untouched");
        let _ = std::fs::remove_file(&link);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotation_flushes_previous_writer_before_opening_new_day() {
        use std::io::Write as _;
        let dir = std::env::temp_dir().join(format!("orion-filelog-rotate-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let prev_path = dir.join("1970-01-01.log");
        let prev_file = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&prev_path)
            .expect("open previous day");
        let mut prev_writer = std::io::BufWriter::new(prev_file);
        writeln!(prev_writer, "buffered=before_rollover").expect("buffer line");
        let mut state = super::FileState {
            day: String::from("1970-01-01"),
            writer: Some(prev_writer),
        };
        let next = FileLogSink::writer_for(&mut state, &dir).expect("opens today file");
        writeln!(next, "today=after_rollover").expect("write today");
        let _ = next.flush();
        let prev_content = std::fs::read_to_string(&prev_path).expect("prev file readable");
        assert_eq!(prev_content, "buffered=before_rollover\n");
        assert_ne!(state.day, "1970-01-01");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
