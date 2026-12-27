//! Opt-in tracker of named in-flight operations with elapsed durations for shutdown drain diagnostics.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Snapshot of one currently active operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveOperation {
    /// Monotonic identifier assigned when the operation entered.
    pub id: u64,
    /// Human-readable operation or route label.
    pub label: String,
    /// Wall-clock duration elapsed since the operation started.
    pub elapsed: Duration,
}

/// Thread-safe registry of active operations with RAII deregistration on drop.
#[derive(Debug, Clone, Default)]
pub struct InFlightTracker {
    next_id: Arc<AtomicU64>,
    active: Arc<Mutex<BTreeMap<u64, (String, Instant)>>>,
}

impl InFlightTracker {
    /// Creates an empty [`InFlightTracker`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a live operation under `label` and returns an RAII guard that
    /// removes the entry automatically on drop or stack unwind.
    #[must_use]
    pub fn enter(&self, label: impl Into<String>) -> InFlightGuard {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed).saturating_add(1);
        let mut guard = match self.active.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.insert(id, (label.into(), Instant::now()));
        InFlightGuard {
            id,
            active: Arc::clone(&self.active),
        }
    }

    /// Returns the number of currently active operations.
    #[must_use]
    pub fn active_count(&self) -> usize {
        let guard = match self.active.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.len()
    }

    /// Captures all active operations ordered longest-running first.
    #[must_use]
    pub fn snapshot(&self) -> Vec<ActiveOperation> {
        let now = Instant::now();
        let guard = match self.active.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let mut items: Vec<ActiveOperation> = guard
            .iter()
            .map(|(&id, (label, started))| ActiveOperation {
                id,
                label: label.clone(),
                elapsed: now.saturating_duration_since(*started),
            })
            .collect();
        items.sort_by(|a, b| b.elapsed.cmp(&a.elapsed).then_with(|| a.id.cmp(&b.id)));
        items
    }
}

/// RAII handle keeping one operation registered in [`InFlightTracker`].
#[derive(Debug)]
pub struct InFlightGuard {
    id: u64,
    active: Arc<Mutex<BTreeMap<u64, (String, Instant)>>>,
}

impl InFlightGuard {
    /// Monotonic identifier of this tracked operation.
    #[must_use]
    pub const fn id(&self) -> u64 {
        self.id
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        let mut guard = match self.active.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.remove(&self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::InFlightTracker;

    #[test]
    fn tracker_lists_active_operations_and_cleans_up_on_drop_and_unwind() {
        let tracker = InFlightTracker::new();
        let g1 = tracker.enter("POST /orders");
        let g2 = tracker.enter("GET /reports");
        assert_eq!(tracker.active_count(), 2);
        let snap = tracker.snapshot();
        assert_eq!(snap.len(), 2);
        assert!(snap.iter().any(|op| op.label == "POST /orders" && op.id == g1.id()));
        assert!(snap.iter().any(|op| op.label == "GET /reports" && op.id == g2.id()));
        drop(g1);
        assert_eq!(tracker.active_count(), 1);
        drop(g2);
        assert_eq!(tracker.active_count(), 0);

        let cloned = tracker.clone();
        let outcome = std::panic::catch_unwind(move || {
            let _g = cloned.enter("POST /panic");
            assert_eq!(cloned.active_count(), 1);
            panic!("simulated handler panic");
        });
        assert!(outcome.is_err());
        assert_eq!(tracker.active_count(), 0, "unwind must deregister operation");
    }
}
