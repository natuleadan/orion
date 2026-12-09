//! Deferred singleton references resolved lazily without busy waiting.

use std::any::{Any, TypeId};
use std::marker::PhantomData;
use std::sync::Arc;
use std::sync::RwLock;

use super::{ForwardSlot, ProviderCatalog};

/// Lazily filled handle to a singleton that may be registered later.
///
/// The handle is a shared slot, so two singletons can reference each other
/// without either factory waiting for the other to be constructed.
#[must_use = "a forward reference is useful only when handed to a provider factory"]
pub struct DeferredCell<T: Any + Send + Sync + 'static> {
    id: TypeId,
    slot: ForwardSlot,
    marker: PhantomData<fn() -> T>,
}

impl<T: Any + Send + Sync + 'static> Clone for DeferredCell<T> {
    fn clone(&self) -> Self {
        Self {
            id: self.id,
            slot: Arc::clone(&self.slot),
            marker: PhantomData,
        }
    }
}

impl<T: Any + Send + Sync + 'static> core::fmt::Debug for DeferredCell<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DeferredCell")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl<T: Any + Send + Sync + 'static> DeferredCell<T> {
    /// Returns the singleton once it has been resolved, or `None` while pending.
    #[must_use]
    pub fn get(&self) -> Option<Arc<T>> {
        let guard = self.slot.read().unwrap_or_else(std::sync::PoisonError::into_inner);
        let value = guard.as_ref()?;
        Arc::clone(value).downcast::<T>().ok()
    }
}

impl ProviderCatalog {
    /// Creates a shared deferred slot for `T`, reusing it on repeated calls.
    pub fn reject<T: Any + Send + Sync + 'static>(&mut self) -> DeferredCell<T> {
        let id = TypeId::of::<T>();
        let slot = self
            .forward_slots
            .entry(id)
            .or_insert_with(|| Arc::new(RwLock::new(None)));
        DeferredCell {
            id,
            slot: Arc::clone(slot),
            marker: PhantomData,
        }
    }

    /// Publishes a resolved singleton into its deferred slot, if one exists.
    pub(crate) fn publish_forward(&self, id: TypeId, value: &Arc<dyn Any + Send + Sync>) {
        if let Some(slot) = self.forward_slots.get(&id) {
            let mut guard = slot.write().unwrap_or_else(std::sync::PoisonError::into_inner);
            *guard = Some(Arc::clone(value));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lifecycle::Scope;

    #[derive(Debug)]
    struct PeerA {
        peer: DeferredCell<PeerB>,
    }

    #[derive(Debug)]
    struct PeerB {
        peer: DeferredCell<PeerA>,
    }

    #[test]
    fn mutual_singletons_resolve_without_waiting() {
        let mut di = ProviderCatalog::new();
        let slot_a = di.reject::<PeerA>();
        let slot_b = di.reject::<PeerB>();
        di.register::<PeerA, _>(Scope::Singleton, Vec::new(), move || PeerA {
            peer: slot_b.clone(),
        });
        di.register::<PeerB, _>(Scope::Singleton, Vec::new(), move || PeerB {
            peer: slot_a.clone(),
        });
        let a = di.try_resolve::<PeerA>().expect("singleton A");
        assert!(a.peer.get().is_none(), "B is not constructed yet");
        let b = di.try_resolve::<PeerB>().expect("singleton B");
        let from_a = a.peer.get().expect("forwarded B");
        let from_b = b.peer.get().expect("forwarded A");
        assert!(Arc::ptr_eq(&from_a, &b), "A sees the cached B instance");
        assert!(Arc::ptr_eq(&from_b, &a), "B sees the cached A instance");
    }
}
