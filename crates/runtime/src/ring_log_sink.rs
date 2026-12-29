//! Fixed-capacity circular [`LogSink`] retaining recent records, supporting
//! non-destructive reads, draining, and eviction accounting.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};

use orion_contracts::LogSink;

/// Hard upper bound on [`RingLogSink`] capacity.
pub const MAX_RING_LOG_CAPACITY: usize = 65_536;

/// In-memory ring-buffer [`LogSink`] retaining the latest `capacity` lines.
///
/// When full, the oldest line is evicted and [`RingLogSink::dropped`] increments.
/// A `capacity` of `0` drops every emitted line while still counting drops.
pub struct RingLogSink {
    capacity: usize,
    entries: Mutex<VecDeque<String>>,
    dropped: AtomicU64,
}

impl core::fmt::Debug for RingLogSink {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RingLogSink")
            .field("capacity", &self.capacity)
            .field("len", &self.len())
            .field("dropped", &self.dropped())
            .finish_non_exhaustive()
    }
}

impl RingLogSink {
    /// Creates a ring log sink with `capacity` clamped to [`MAX_RING_LOG_CAPACITY`].
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let clamped = capacity.min(MAX_RING_LOG_CAPACITY);
        Self {
            capacity: clamped,
            entries: Mutex::new(VecDeque::with_capacity(clamped.min(1_024))),
            dropped: AtomicU64::new(0),
        }
    }

    /// Returns the configured maximum number of retained lines.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Returns the number of currently buffered lines.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Returns `true` when no lines are currently buffered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Cumulative count of log lines overwritten when the ring reached capacity.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Acquire)
    }

    /// Copies retained log lines in insertion order without clearing the buffer.
    #[must_use]
    pub fn snapshot(&self) -> Vec<String> {
        let guard = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        guard.iter().cloned().collect()
    }

    /// Removes and returns all buffered lines in FIFO order without resetting [`Self::dropped`].
    #[must_use]
    pub fn drain(&self) -> Vec<String> {
        let mut guard = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        guard.drain(..).collect()
    }

    /// Clears all buffered lines without resetting [`Self::dropped`].
    pub fn clear(&self) {
        let mut guard = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        guard.clear();
    }
}

impl LogSink for RingLogSink {
    fn emit(&self, line: &str) {
        if self.capacity == 0 {
            self.dropped.fetch_add(1, Ordering::AcqRel);
            return;
        }
        let mut guard = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.len() >= self.capacity {
            let _ = guard.pop_front();
            self.dropped.fetch_add(1, Ordering::AcqRel);
        }
        guard.push_back(line.to_owned());
    }
}

#[cfg(test)]
mod tests {
    use orion_contracts::LogSink;

    use super::RingLogSink;

    #[test]
    fn ring_sink_wraps_counts_evictions_snapshots_and_drains() {
        let zero = RingLogSink::new(0);
        zero.emit("a");
        zero.emit("b");
        assert!(zero.is_empty());
        assert_eq!(zero.dropped(), 2);

        let sink = RingLogSink::new(3);
        for item in ["1", "2", "3", "4", "5"] {
            sink.emit(item);
        }
        assert_eq!(sink.len(), 3);
        assert_eq!(sink.dropped(), 2);
        assert_eq!(sink.snapshot(), vec!["3", "4", "5"]);
        assert_eq!(sink.len(), 3, "snapshot is non-destructive");
        assert_eq!(sink.drain(), vec!["3", "4", "5"]);
        assert!(sink.is_empty());
        assert_eq!(sink.dropped(), 2, "drain preserves dropped count");

        sink.emit("6");
        sink.clear();
        assert!(sink.is_empty());
        assert_eq!(sink.dropped(), 2, "clear preserves dropped count");
    }
}
