//! Deferred singleton references resolved lazily without busy waiting.

use std::any::{Any, TypeId};
use std::future::Future;
use std::marker::PhantomData;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use super::ProviderCatalog;

/// Shared promise cell behind every [`DeferredRef`] of one type.
pub(crate) type DeferredSlot = Arc<DeferredCell>;

/// Lifecycle of a deferred slot: pending (with registered wakers),
/// resolved, or rejected with a reason.
pub(crate) enum DeferredState {
    /// No value yet; waiters are woken on publish/reject.
    Pending { waiters: Vec<Waker> },
    /// The singleton was published.
    Ready(Arc<dyn Any + Send + Sync>),
    /// Resolution failed; carries the failure reason.
    Failed(String),
}

/// Promise cell for one deferred singleton type.
pub(crate) struct DeferredCell {
    state: Mutex<DeferredState>,
}

impl DeferredCell {
    fn pending() -> Self {
        Self { state: Mutex::new(DeferredState::Pending { waiters: Vec::new() }) }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, DeferredState> {
        self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn publish(&self, value: Arc<dyn Any + Send + Sync>) {
        let waiters = {
            let mut guard = self.lock();
            match std::mem::replace(&mut *guard, DeferredState::Ready(value)) {
                DeferredState::Pending { waiters } => waiters,
                previous => {
                    *guard = previous;
                    return;
                }
            }
        };
        for waker in waiters {
            waker.wake();
        }
    }

    fn reject(&self, reason: String) {
        let waiters = {
            let mut guard = self.lock();
            match std::mem::replace(&mut *guard, DeferredState::Failed(reason)) {
                DeferredState::Pending { waiters } => waiters,
                previous => {
                    *guard = previous;
                    return;
                }
            }
        };
        for waker in waiters {
            waker.wake();
        }
    }

    fn register_waker(&self, waker: &Waker) {
        let mut guard = self.lock();
        if let DeferredState::Pending { waiters } = &mut *guard
            && !waiters.iter().any(|waiting| waiting.will_wake(waker))
        {
            waiters.push(waker.clone());
        }
    }
}

/// Snapshot of a [`DeferredRef`] state.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "closed promise-state set")]
pub enum DeferredRefState {
    /// Not published yet.
    Pending,
    /// A value is available.
    Ready,
    /// Resolution was rejected with this reason.
    Failed(String),
}

/// Lazily filled handle to a singleton that may be registered later.
///
/// The handle is a shared slot, so two singletons can reference each other
/// without either factory waiting for the other to be constructed.
#[must_use = "a forward reference is useful only when handed to a provider factory"]
pub struct DeferredRef<T: Any + Send + Sync + 'static> {
    id: TypeId,
    slot: DeferredSlot,
    marker: PhantomData<fn() -> T>,
}

impl<T: Any + Send + Sync + 'static> Clone for DeferredRef<T> {
    fn clone(&self) -> Self {
        Self {
            id: self.id,
            slot: Arc::clone(&self.slot),
            marker: PhantomData,
        }
    }
}

impl<T: Any + Send + Sync + 'static> core::fmt::Debug for DeferredRef<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DeferredRef")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl<T: Any + Send + Sync + 'static> DeferredRef<T> {
    /// Returns the singleton once it has been resolved, or `None` while pending.
    #[must_use]
    pub fn get(&self) -> Option<Arc<T>> {
        let guard = self.slot.lock();
        match &*guard {
            DeferredState::Ready(value) => Arc::clone(value).downcast::<T>().ok(),
            DeferredState::Pending { .. } | DeferredState::Failed(_) => None,
        }
    }

    /// Snapshot of this reference's resolution state.
    #[must_use]
    pub fn state(&self) -> DeferredRefState {
        match &*self.slot.lock() {
            DeferredState::Pending { .. } => DeferredRefState::Pending,
            DeferredState::Ready(_) => DeferredRefState::Ready,
            DeferredState::Failed(reason) => DeferredRefState::Failed(reason.clone()),
        }
    }

    /// Rejects the pending slot with `reason`, waking every waiter.
    /// Publishing (or rejecting) an already-settled slot is a no-op.
    pub fn reject(&self, reason: impl Into<String>) {
        self.slot.reject(reason.into());
    }

    /// Future resolving to the singleton once published (`None` when
    /// the slot was rejected). Registers the current task as a waker
    /// while pending instead of busy-waiting.
    #[must_use]
    pub fn wait(&self) -> DeferredWait<'_, T> {
        DeferredWait { slot: &self.slot, marker: PhantomData }
    }
}

/// Future returned by [`DeferredRef::wait`].
pub struct DeferredWait<'a, T: Any + Send + Sync + 'static> {
    slot: &'a DeferredSlot,
    marker: PhantomData<fn() -> T>,
}

impl<T: Any + Send + Sync + 'static> core::fmt::Debug for DeferredWait<'_, T> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.debug_struct("DeferredWait").finish_non_exhaustive()
    }
}

impl<T: Any + Send + Sync + 'static> Future for DeferredWait<'_, T> {
    type Output = Option<Arc<T>>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let slot = self.slot;
        {
            let guard = slot.lock();
            match &*guard {
                DeferredState::Ready(value) => return Poll::Ready(Arc::clone(value).downcast::<T>().ok()),
                DeferredState::Failed(_) => return Poll::Ready(None),
                DeferredState::Pending { .. } => {}
            }
        }
        slot.register_waker(cx.waker());
        // Re-check after registering: a publish racing the first check
        // must not strand this waiter un-woken.
        let guard = slot.lock();
        match &*guard {
            DeferredState::Ready(value) => Poll::Ready(Arc::clone(value).downcast::<T>().ok()),
            DeferredState::Failed(_) => Poll::Ready(None),
            DeferredState::Pending { .. } => Poll::Pending,
        }
    }
}

impl ProviderCatalog {
    /// Creates a shared deferred slot for `T`, reusing it on repeated calls.
    pub fn deferred_ref<T: Any + Send + Sync + 'static>(&mut self) -> DeferredRef<T> {
        let id = TypeId::of::<T>();
        let slot = self
            .deferred_slots
            .entry(id)
            .or_insert_with(|| Arc::new(DeferredCell::pending()));
        DeferredRef {
            id,
            slot: Arc::clone(slot),
            marker: PhantomData,
        }
    }

    /// Publishes a resolved singleton into its deferred slot, if one exists.
    pub(crate) fn publish_forward(&self, id: TypeId, value: &Arc<dyn Any + Send + Sync>) {
        if let Some(slot) = self.deferred_slots.get(&id) {
            slot.publish(Arc::clone(value));
        }
    }

    /// Rejects a deferred slot whose async resolution failed, waking waiters.
    pub(crate) fn fail_forward(&self, id: TypeId, reason: String) {
        if let Some(slot) = self.deferred_slots.get(&id) {
            slot.reject(reason);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lifecycle::Scope;

    #[derive(Debug)]
    struct PeerA {
        peer: DeferredRef<PeerB>,
    }

    #[derive(Debug)]
    struct PeerB {
        peer: DeferredRef<PeerA>,
    }

    #[test]
    fn mutual_singletons_resolve_without_waiting() {
        let mut di = ProviderCatalog::new();
        let slot_a = di.deferred_ref::<PeerA>();
        let slot_b = di.deferred_ref::<PeerB>();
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

    #[test]
    fn states_transition_pending_ready_and_failed() {
        let mut di = ProviderCatalog::new();
        let ready = di.deferred_ref::<PeerA>();
        assert_eq!(ready.state(), DeferredRefState::Pending);
        assert!(ready.get().is_none());
        let id = std::any::TypeId::of::<PeerA>();
        let erased: Arc<dyn Any + Send + Sync> = Arc::new(PeerA { peer: di.deferred_ref::<PeerB>() });
        di.publish_forward(id, &erased);
        assert_eq!(ready.state(), DeferredRefState::Ready);
        assert!(ready.get().is_some());

        let failed = di.deferred_ref::<PeerB>();
        failed.reject("boom");
        assert_eq!(failed.state(), DeferredRefState::Failed(String::from("boom")));
        assert!(failed.get().is_none());
        // Settled slots ignore later transitions.
        failed.reject("again");
        assert_eq!(failed.state(), DeferredRefState::Failed(String::from("boom")));
    }

    #[tokio::test]
    async fn wait_wakes_on_publish_and_reject() {
        let mut di = ProviderCatalog::new();
        let slot = di.deferred_ref::<PeerA>();
        let waiting = slot.clone();
        let task = tokio::spawn(async move { waiting.wait().await });
        let id = std::any::TypeId::of::<PeerA>();
        let erased: Arc<dyn Any + Send + Sync> = Arc::new(PeerA { peer: di.deferred_ref::<PeerB>() });
        di.publish_forward(id, &erased);
        assert!(task.await.expect("waiter finishes").is_some(), "waiter observed the publish");

        let rejected = di.deferred_ref::<PeerB>();
        let waiting = rejected.clone();
        let task = tokio::spawn(async move { waiting.wait().await });
        rejected.reject("nope");
        assert!(task.await.expect("waiter finishes").is_none(), "waiter observed the rejection");
    }
}
