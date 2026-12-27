//! Shared cache generation and exact-prefix corrupt-key eviction.
//!
//! Response cache keys have the fixed shape `{prefix}|{sha256}` where the
//! digest is 64 lowercase hex characters. Removing a full key therefore never
//! matches another route prefix or another digest that merely shares the
//! route prefix.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use orion_contracts::{CacheStore, DomainError};

/// Monotonic generation shared by every handle of one cache.
#[derive(Clone, Default)]
pub(super) struct CacheGeneration {
    epoch: Arc<AtomicU64>,
}

impl CacheGeneration {
    /// Creates a generation starting at zero.
    pub(super) fn new() -> Self {
        Self::default()
    }

    /// Returns the current generation for publication checks.
    pub(super) fn current(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    /// Advances the generation, invalidating in-flight publications.
    pub(super) fn invalidate(&self) {
        self.epoch.fetch_add(1, Ordering::AcqRel);
    }
}

/// Evicts one corrupted entry using its full fixed-shape key.
pub(super) async fn evict_corrupt_key(store: &dyn CacheStore, key: &str) {
    let _ = store.remove_by_prefix(key).await;
}

/// Advances the generation and removes entries under the exact route prefix.
///
/// # Errors
///
/// Propagates the store's [`DomainError`] when removal fails.
pub(super) async fn invalidate_route_prefix(
    store: &dyn CacheStore,
    generation: &CacheGeneration,
    prefix: &str,
) -> Result<u64, DomainError> {
    generation.invalidate();
    store.remove_by_prefix(&format!("{prefix}|")).await
}

/// Maximum number of in-flight request generations kept for cancellation pruning.
pub(super) const MAX_TRACKED_REQUEST_GENERATIONS: usize = 4096;

/// Bounded per-request generation tracker keyed by cache key and correlation id.
pub(super) struct RequestGenerations {
    entries: Mutex<BTreeMap<(String, [u8; 16]), u64>>,
}

impl RequestGenerations {
    pub(super) fn new() -> Self {
        Self { entries: Mutex::new(BTreeMap::new()) }
    }

    pub(super) fn remember(&self, cache_key: &str, correlation: [u8; 16], epoch: u64) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let slot = (String::from(cache_key), correlation);
        if !entries.contains_key(&slot) && entries.len() >= MAX_TRACKED_REQUEST_GENERATIONS {
            entries.pop_first();
        }
        entries.insert(slot, epoch);
    }

    pub(super) fn take(&self, cache_key: &str, correlation: [u8; 16]) -> Option<u64> {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&(String::from(cache_key), correlation))
    }

    #[cfg(test)]
    pub(super) fn tracked(&self) -> usize {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner).len()
    }
}
