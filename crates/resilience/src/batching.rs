//! Pull-based byte-batch and interval-gate helpers (`no_std`, caller owns the tick).

use alloc::vec::Vec;

/// Buffers items until their combined byte size reaches a capacity.
#[derive(Debug, Clone)]
pub struct ByteBatcher<T> {
    pending: Vec<T>,
    pending_bytes: u64,
    capacity_bytes: u64,
}

impl<T> ByteBatcher<T> {
    /// Creates a batcher flushing at `capacity_bytes` (minimum 1).
    #[must_use]
    pub fn new(capacity_bytes: u64) -> Self {
        Self {
            pending: Vec::new(),
            pending_bytes: 0,
            capacity_bytes: capacity_bytes.max(1),
        }
    }

    /// Buffers `item` with `size_bytes` (zero counts as one byte).
    ///
    /// Capacity is strict: a batch never exceeds `capacity_bytes`. An
    /// item that would overflow the buffered batch flushes that batch
    /// first and starts the next one; an item that exactly reaches the
    /// capacity flushes together with the batch (a single item larger
    /// than the capacity flushes alone).
    pub fn offer(&mut self, item: T, size_bytes: u64) -> Option<Vec<T>> {
        let size = size_bytes.max(1);
        if !self.pending.is_empty() && self.pending_bytes.saturating_add(size) > self.capacity_bytes {
            let flushed = self.take_all();
            self.pending.push(item);
            self.pending_bytes = size;
            return Some(flushed);
        }
        self.pending.push(item);
        self.pending_bytes = self.pending_bytes.saturating_add(size);
        if self.pending_bytes >= self.capacity_bytes {
            Some(self.take_all())
        } else {
            None
        }
    }

    /// Drains the buffered items in arrival order (empty when nothing is buffered).
    pub fn take_all(&mut self) -> Vec<T> {
        self.pending_bytes = 0;
        core::mem::take(&mut self.pending)
    }

    /// Returns how many items are currently buffered.
    #[must_use]
    pub fn len(&self) -> usize {
        self.pending.len()
    }

    /// Returns `true` when nothing is buffered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }
}

/// Fires a closure only when a full period has passed since the last firing.
#[derive(Debug, Clone, Copy)]
pub struct IntervalGate {
    period_ms: u64,
    last_fired_ms: Option<u64>,
}

impl IntervalGate {
    /// Creates a gate allowing one firing per `period_ms`.
    #[must_use]
    pub const fn new(period_ms: u64) -> Self {
        Self {
            period_ms,
            last_fired_ms: None,
        }
    }

    /// Runs `f` when the interval since the last firing has elapsed at `now_ms`.
    ///
    /// Returns `true` when `f` ran.
    pub fn run_if_due(&mut self, now_ms: u64, f: impl FnOnce()) -> bool {
        let due = self
            .last_fired_ms
            .is_none_or(|last| now_ms.saturating_sub(last) >= self.period_ms);
        if due {
            self.last_fired_ms = Some(now_ms);
            f();
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use core::sync::atomic::{AtomicUsize, Ordering};

    use super::{ByteBatcher, IntervalGate};

    #[test]
    fn batcher_flushes_at_byte_capacity_and_on_demand() {
        let mut batcher = ByteBatcher::new(10);
        assert_eq!(batcher.offer("a", 4), None);
        assert_eq!(batcher.offer("b", 4), None);
        // "c" would overflow the strict capacity: [a, b] flushes first
        // and "c" starts the next batch instead of inflating this one.
        assert_eq!(batcher.offer("c", 4), Some(vec!["a", "b"]));
        assert_eq!(batcher.offer("d", 1), None);
        assert_eq!(batcher.take_all(), ["c", "d"]);
        assert_eq!(batcher.take_all().len(), 0, "second drain yields nothing");
        // An item larger than the whole capacity flushes alone.
        assert_eq!(batcher.offer("big", 99), Some(vec!["big"]));
        assert!(batcher.is_empty());
    }

    #[test]
    fn interval_gate_fires_once_per_period() {
        let calls = AtomicUsize::new(0);
        let mut gate = IntervalGate::new(100);
        assert!(gate.run_if_due(0, || {
            calls.fetch_add(1, Ordering::SeqCst);
        }));
        assert!(!gate.run_if_due(50, || {
            calls.fetch_add(1, Ordering::SeqCst);
        }));
        assert!(gate.run_if_due(100, || {
            calls.fetch_add(1, Ordering::SeqCst);
        }));
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }
}
