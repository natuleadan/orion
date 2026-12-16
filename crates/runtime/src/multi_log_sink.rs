//! Fan-out [`LogSink`] composing several sinks behind one handle.
//!
//! The additive-writer shape: configure one destination (for example a
//! rotating file) and add another (for example the console) without
//! changing the logging call sites. Emission is best-effort per sink,
//! matching the `LogSink` contract: a failing destination does not
//! prevent delivery to the remaining sinks (a panicking or blocking
//! sink still can, since delivery is sequential).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use orion_contracts::LogSink;

/// [`LogSink`] fanning each record out to every registered sink.
pub struct MultiLogSink {
    sinks: Vec<Arc<dyn LogSink>>,
    emitted: AtomicU64,
    closed: AtomicBool,
}

impl core::fmt::Debug for MultiLogSink {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MultiLogSink")
            .field("sink_count", &self.sinks.len())
            .field("emitted", &self.emitted.load(Ordering::Acquire))
            .field("closed", &self.closed.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

impl Default for MultiLogSink {
    fn default() -> Self {
        Self::new()
    }
}

impl MultiLogSink {
    /// Creates an empty fan-out sink (records are counted and discarded).
    #[must_use]
    pub fn new() -> Self {
        Self { sinks: Vec::new(), emitted: AtomicU64::new(0), closed: AtomicBool::new(false) }
    }

    /// Creates a fan-out sink over existing sinks, in registration order.
    #[must_use]
    pub fn with_sinks(sinks: Vec<Arc<dyn LogSink>>) -> Self {
        Self { sinks, emitted: AtomicU64::new(0), closed: AtomicBool::new(false) }
    }

    /// Appends one sink to the fan-out, returning the extended sink.
    #[must_use]
    pub fn with_sink(mut self, sink: Arc<dyn LogSink>) -> Self {
        self.sinks.push(sink);
        self
    }

    /// Returns how many destination sinks are registered.
    #[must_use]
    pub fn sink_count(&self) -> usize {
        self.sinks.len()
    }

    /// Returns how many records were fanned out (one per `emit` call).
    #[must_use]
    pub fn emitted_count(&self) -> u64 {
        self.emitted.load(Ordering::Acquire)
    }
}

impl LogSink for MultiLogSink {
    fn emit(&self, line: &str) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        for sink in &self.sinks {
            sink.emit(line);
        }
        self.emitted.fetch_add(1, Ordering::AcqRel);
    }

    fn flush(&self) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        for sink in &self.sinks {
            sink.flush();
        }
    }

    fn close(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        for sink in &self.sinks {
            sink.flush();
            sink.close();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Debug, Default)]
    struct VecSink {
        lines: Arc<Mutex<Vec<String>>>,
        closed: Arc<AtomicBool>,
    }

    impl LogSink for VecSink {
        fn emit(&self, line: &str) {
            self.lines.lock().expect("sink lock").push(line.to_owned());
        }

        fn flush(&self) {}

        fn close(&self) {
            self.closed.store(true, Ordering::Release);
        }
    }

    #[test]
    fn fan_out_delivers_to_every_sink_and_counts_once_per_record() {
        let first = Arc::new(VecSink::default());
        let second = Arc::new(VecSink::default());
        let first_lines = Arc::clone(&first.lines);
        let second_lines = Arc::clone(&second.lines);
        let tee = MultiLogSink::new()
            .with_sink(first)
            .with_sink(second);
        assert_eq!(tee.sink_count(), 2);
        tee.emit("one");
        tee.emit("two");
        assert_eq!(tee.emitted_count(), 2);
        assert_eq!(*first_lines.lock().expect("lock"), vec![String::from("one"), String::from("two")]);
        assert_eq!(*second_lines.lock().expect("lock"), vec![String::from("one"), String::from("two")]);
        tee.close();
        tee.emit("three");
        assert_eq!(tee.emitted_count(), 2, "closed tee drops further records");
    }
}
