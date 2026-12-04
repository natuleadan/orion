//! Cooperative single-flight deduplication for cache loads.

use std::collections::BTreeSet;
use std::sync::Mutex;

/// Tracks in-flight keys so concurrent loads collapse onto one backend call.
#[derive(Debug, Default)]
pub struct SingleFlight {
    in_flight: Mutex<BTreeSet<String>>,
}

impl SingleFlight {
    /// Creates an empty tracker.
    #[must_use]
    pub fn new() -> Self {
        Self {
            in_flight: Mutex::new(BTreeSet::new()),
        }
    }

    /// Attempts to become the loader for `key`.
    ///
    /// Returns `true` for the first caller; concurrent callers observe `false`
    /// and must wait for the winner instead of querying the backend.
    pub fn try_acquire(&self, key: &str) -> bool {
        self.in_flight.lock().is_ok_and(|mut guard| guard.insert(String::from(key)))
    }

    /// Releases `key` after the winning load completes.
    pub fn release(&self, key: &str) {
        if let Ok(mut guard) = self.in_flight.lock() {
            guard.remove(key);
        }
    }

    /// Returns the number of keys currently loading.
    pub fn in_flight_count(&self) -> usize {
        self.in_flight.lock().map_or(0, |guard| guard.len())
    }
}
