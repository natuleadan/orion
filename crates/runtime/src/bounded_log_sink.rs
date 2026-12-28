//! Opt-in bounded queue sink with counted drops and explicit flush.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use orion_contracts::LogSink;

/// Log sink buffering up to `capacity` lines; overflow is dropped and counted.
///
/// Portable and synchronous: `emit` never blocks on the wrapped sink, while
/// `flush`/`close` drain queued lines to the inner sink in FIFO order.
pub struct BoundedLogSink {
    inner: Arc<dyn LogSink>,
    capacity: usize,
    queue: Mutex<VecDeque<String>>,
    dropped: AtomicU64,
    flushed: AtomicU64,
}

impl core::fmt::Debug for BoundedLogSink {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BoundedLogSink")
            .field("capacity", &self.capacity)
            .field("dropped", &self.dropped())
            .field("flushed", &self.flushed())
            .finish_non_exhaustive()
    }
}

impl BoundedLogSink {
    /// Creates a bounded sink forwarding flushed lines to `inner`.
    #[must_use]
    pub fn new(inner: Arc<dyn LogSink>, capacity: usize) -> Self {
        Self {
            inner,
            capacity: capacity.max(1),
            queue: Mutex::new(VecDeque::new()),
            dropped: AtomicU64::new(0),
            flushed: AtomicU64::new(0),
        }
    }

    /// Returns the number of lines dropped because the queue was full.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Acquire)
    }

    /// Returns the number of lines delivered to the inner sink by flushes.
    #[must_use]
    pub fn flushed(&self) -> u64 {
        self.flushed.load(Ordering::Acquire)
    }

    /// Returns the number of lines currently queued.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner).len()
    }

    fn drain(&self) -> Vec<String> {
        let taken = {
            let mut queue = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
            core::mem::take(&mut *queue)
        };
        taken.into()
    }
}

impl LogSink for BoundedLogSink {
    fn emit(&self, line: &str) {
        let mut queue = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        if queue.len() >= self.capacity {
            self.dropped.fetch_add(1, Ordering::AcqRel);
            return;
        }
        queue.push_back(line.to_owned());
    }

    fn flush(&self) {
        for line in self.drain() {
            self.inner.emit(&line);
            self.flushed.fetch_add(1, Ordering::AcqRel);
        }
        self.inner.flush();
    }

    fn close(&self) {
        self.flush();
        self.inner.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Capture {
        lines: Mutex<Vec<String>>,
        closed: AtomicU64,
    }

    impl LogSink for Capture {
        fn emit(&self, line: &str) {
            self.lines.lock().expect("lines").push(line.to_owned());
        }

        fn close(&self) {
            self.closed.fetch_add(1, Ordering::AcqRel);
        }
    }

    #[test]
    fn overflow_is_counted_and_flush_drains_in_order() {
        let capture = Arc::new(Capture::default());
        let strong = Arc::clone(&capture);
        let sink = BoundedLogSink::new(strong, 2);
        sink.emit("one");
        sink.emit("two");
        sink.emit("three");
        assert_eq!(sink.pending(), 2);
        assert_eq!(sink.dropped(), 1, "overflow counted, never silent");
        sink.flush();
        assert_eq!(sink.pending(), 0);
        assert_eq!(sink.flushed(), 2);
        assert_eq!(*capture.lines.lock().expect("lines"), vec!["one".to_owned(), "two".to_owned()]);
        sink.close();
        assert_eq!(capture.closed.load(Ordering::Acquire), 1);
    }
}
