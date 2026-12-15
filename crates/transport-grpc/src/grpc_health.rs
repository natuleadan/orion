//! Dynamic gRPC health state with watcher notification.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};

#[cfg(feature = "reflection")]
use crate::stream::GrpcReflectionRegistry;

/// Canonical health outcome for a service known to the reflection registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "canonical health response states")]
pub enum ServicingStatus {
    /// Service is not registered.
    UnknownService,
    /// Service is registered and serving.
    Serving,
    /// Service is registered but temporarily unavailable.
    NotServing,
}

/// Backwards-compatible alias for the canonical health outcome.
pub type GrpcHealthStatus = ServicingStatus;

#[derive(Debug)]
struct HealthSlot {
    state: Mutex<(ServicingStatus, u64)>,
    ready: Condvar,
}

impl HealthSlot {
    fn new() -> Self {
        Self {
            state: Mutex::new((ServicingStatus::UnknownService, 0)),
            ready: Condvar::new(),
        }
    }

    fn publish(&self, status: ServicingStatus) {
        if let Ok(mut guard) = self.state.lock() {
            guard.0 = status;
            guard.1 = guard.1.wrapping_add(1);
        }
        self.ready.notify_all();
    }

    fn snapshot(&self) -> (ServicingStatus, u64) {
        *self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Receiver handle observing one service's health transitions.
///
/// Publications are generation-stamped: a status published before
/// [`Self::recv`] is called is returned immediately instead of being lost,
/// Watchers obtained from separate subscriptions consume generations
/// independently; clones of one watcher share its consumption cursor.
#[derive(Debug, Clone)]
pub struct HealthWatcher {
    slot: Arc<HealthSlot>,
    seen_generation: Arc<AtomicU64>,
}

impl HealthWatcher {
    /// Blocks until a publication newer than the last consumed one exists,
    /// then returns the latest known status.
    #[must_use]
    pub fn recv(&self) -> ServicingStatus {
        let mut guard = self.slot.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            let (status, generation) = *guard;
            if generation != self.seen_generation.load(Ordering::SeqCst) {
                self.seen_generation.store(generation, Ordering::SeqCst);
                return status;
            }
            guard = self
                .slot
                .ready
                .wait(guard)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }

    /// Returns the latest known status without blocking.
    #[must_use]
    pub fn current(&self) -> ServicingStatus {
        self.slot.snapshot().0
    }
}

/// Health service backed by the reflection registry plus dynamic overrides.
#[derive(Debug, Default, Clone)]
pub struct GrpcHealthService {
    overrides: Arc<RwLock<BTreeMap<String, ServicingStatus>>>,
    slots: Arc<RwLock<BTreeMap<String, Arc<HealthSlot>>>>,
}

impl GrpcHealthService {
    /// Creates an empty health service (no overrides).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the health of `service` using only the registered service set.
    #[cfg(feature = "reflection")]
    pub fn check(registry: &GrpcReflectionRegistry, service: &str) -> ServicingStatus {
        if registry
            .list_descriptors()
            .iter()
            .any(|descriptor| descriptor.name == service)
            || registry.list_services().iter().any(|name| name == service)
        {
            ServicingStatus::Serving
        } else {
            ServicingStatus::UnknownService
        }
    }

    /// Returns the effective status for `service`: dynamic override when set,
    /// otherwise the registry membership verdict.
    #[cfg(feature = "reflection")]
    #[must_use]
    pub fn status(&self, registry: &GrpcReflectionRegistry, service: &str) -> ServicingStatus {
        self.override_status(service)
            .unwrap_or_else(|| Self::check(registry, service))
    }

    /// Returns the dynamic override for `service`, if one was published.
    #[must_use]
    pub fn override_status(&self, service: &str) -> Option<ServicingStatus> {
        self.overrides.read().ok().and_then(|guard| guard.get(service).copied())
    }

    /// Publishes a dynamic status override and wakes watchers of `service`.
    pub fn set_status(&self, service: &str, status: ServicingStatus) {
        if let Ok(mut guard) = self.overrides.write() {
            guard.insert(String::from(service), status);
        }
        let slot = self
            .slots
            .read()
            .ok()
            .and_then(|slots| slots.get(service).cloned());
        if let Some(slot) = slot {
            slot.publish(status);
        }
    }

    /// Subscribes to future status publications for `service`.
    #[must_use]
    pub fn watch_status(&self, service: &str) -> HealthWatcher {
        let slot = {
            let mut slots = self.slots.write().unwrap_or_else(std::sync::PoisonError::into_inner);
            let slot = slots.entry(String::from(service)).or_insert_with(|| Arc::new(HealthSlot::new()));
            Arc::clone(slot)
        };
        if let Some(status) = self.override_status(service) {
            slot.publish(status);
        }
        let seen_generation = Arc::new(AtomicU64::new(slot.snapshot().1));
        HealthWatcher { slot, seen_generation }
    }
}
