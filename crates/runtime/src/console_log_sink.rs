//! Opt-in console [`LogSink`] writing one line per record to stdout or stderr.

use std::io::{self, Write};
use std::sync::Mutex;

use orion_contracts::LogSink;

struct ConsoleState {
    writer: Box<dyn Write + Send>,
    closed: bool,
    emitted: u64,
    failed: u64,
}

/// Reference [`LogSink`] appending each line to a console stream.
///
/// Emission is best-effort: write failures increment the failed counter and
/// are swallowed so logging never fails the request path, matching the
/// `LogSink` contract. After [`LogSink::close`], lines are dropped.
pub struct ConsoleLogSink {
    name: &'static str,
    state: Mutex<ConsoleState>,
}

impl core::fmt::Debug for ConsoleLogSink {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let (emitted, failed, closed) = self
            .state
            .lock()
            .map_or((0, 0, false), |guard| (guard.emitted, guard.failed, guard.closed));
        f.debug_struct("ConsoleLogSink")
            .field("stream", &self.name)
            .field("emitted", &emitted)
            .field("failed", &failed)
            .field("closed", &closed)
            .finish_non_exhaustive()
    }
}

impl Default for ConsoleLogSink {
    fn default() -> Self {
        Self::stdout()
    }
}

impl ConsoleLogSink {
    /// Creates a sink writing to standard output.
    #[must_use]
    pub fn stdout() -> Self {
        Self::with_writer("stdout", Box::new(io::stdout()))
    }

    /// Creates a sink writing to standard error.
    #[must_use]
    pub fn stderr() -> Self {
        Self::with_writer("stderr", Box::new(io::stderr()))
    }

    /// Creates a sink writing to a caller-provided writer (tests, captures).
    #[must_use]
    pub fn with_writer(name: &'static str, writer: Box<dyn Write + Send>) -> Self {
        Self {
            name,
            state: Mutex::new(ConsoleState { writer, closed: false, emitted: 0, failed: 0 }),
        }
    }

    /// Returns how many lines were written successfully.
    #[must_use]
    pub fn emitted_count(&self) -> u64 {
        self.state.lock().map_or(0, |guard| guard.emitted)
    }

    /// Returns how many lines failed to write.
    #[must_use]
    pub fn failed_count(&self) -> u64 {
        self.state.lock().map_or(0, |guard| guard.failed)
    }
}

impl LogSink for ConsoleLogSink {
    fn emit(&self, line: &str) {
        let Ok(mut guard) = self.state.lock() else {
            return;
        };
        if guard.closed {
            return;
        }
        let ok = guard.writer.write_all(line.as_bytes()).is_ok()
            && guard.writer.write_all(b"\n").is_ok();
        if ok {
            guard.emitted = guard.emitted.saturating_add(1);
        } else {
            guard.failed = guard.failed.saturating_add(1);
        }
    }

    fn flush(&self) {
        if let Ok(mut guard) = self.state.lock() {
            let _ignored = guard.writer.flush();
        }
    }

    fn close(&self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.closed = true;
            let _ignored = guard.writer.flush();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ConsoleLogSink, LogSink};
    use std::io::{self, Write};
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);

    impl Write for Capture {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct Broken;

    impl Write for Broken {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed stream"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn console_sink_writes_lines_and_counts_outcomes() {
        let capture = Capture::default();
        let sink = ConsoleLogSink::with_writer("capture", Box::new(capture.clone()));
        sink.emit("first");
        sink.emit("second");
        sink.flush();
        assert_eq!(sink.emitted_count(), 2, "two lines written");
        assert_eq!(sink.failed_count(), 0, "no failures");
        let text = String::from_utf8(capture.0.lock().expect("capture lock").clone())
            .expect("utf8 capture");
        assert_eq!(text, "first\nsecond\n", "one line per record");
        sink.close();
        sink.emit("after-close");
        assert_eq!(sink.emitted_count(), 2, "closed sink drops lines");
    }

    #[test]
    fn console_sink_swallows_write_failures() {
        let sink = ConsoleLogSink::with_writer("broken", Box::new(Broken));
        sink.emit("lost");
        assert_eq!(sink.failed_count(), 1, "failure counted");
        assert_eq!(sink.emitted_count(), 0, "nothing emitted");
    }
}
