//! Reactive configuration center with atomic snapshots and subscriber notifications.

use std::sync::{
    Arc, Mutex, RwLock,
    atomic::{AtomicU64, Ordering},
};

use crate::RuntimeError;

/// Listener invoked whenever the active configuration snapshot changes.
pub type ConfigListener<T> = Arc<dyn Fn(&T) + Send + Sync>;

type ListenerList<T> = Vec<(u64, ConfigListener<T>)>;

/// Hexagonal source port supplying serialized configuration payloads.
pub trait ConfigSourcePort: Send + Sync {
    /// Fetches the latest raw configuration string.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError`] if the underlying config source cannot be read.
    fn load_raw(&self) -> Result<String, RuntimeError>;
}

/// Thread-safe reactive configuration holder with snapshot reads and change listeners.
#[derive(Clone)]
pub struct LiveConfig<T> {
    snapshot: Arc<RwLock<Arc<T>>>,
    listeners: Arc<Mutex<ListenerList<T>>>,
    next_listener_id: Arc<AtomicU64>,
}

impl<T: core::fmt::Debug> core::fmt::Debug for LiveConfig<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let count = self.listeners.lock().map_or(0, |g| g.len());
        f.debug_struct("LiveConfig")
            .field("listeners", &count)
            .finish_non_exhaustive()
    }
}

impl<T: Send + Sync + 'static> LiveConfig<T> {
    /// Creates a [`LiveConfig`] seeded with `initial`.
    #[must_use]
    pub fn new(initial: T) -> Self {
        Self {
            snapshot: Arc::new(RwLock::new(Arc::new(initial))),
            listeners: Arc::new(Mutex::new(Vec::new())),
            next_listener_id: Arc::new(AtomicU64::new(1)),
        }
    }

    /// Returns a cloned [`Arc`] to the current configuration snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::LockPoisoned`] if the snapshot lock is poisoned.
    pub fn snapshot(&self) -> Result<Arc<T>, RuntimeError> {
        self.snapshot
            .read()
            .map(|guard| Arc::clone(&guard))
            .map_err(|_e| RuntimeError::LockPoisoned)
    }

    /// Registers a listener invoked synchronously on future updates.
    ///
    /// Returns the listener id for [`Self::remove_listener`].
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::LockPoisoned`] if the listener lock is poisoned.
    pub fn add_listener(&self, listener: ConfigListener<T>) -> Result<u64, RuntimeError> {
        let id = self.next_listener_id.fetch_add(1, Ordering::SeqCst);
        let mut guard = self.listeners.lock().map_err(|_e| RuntimeError::LockPoisoned)?;
        guard.push((id, listener));
        Ok(id)
    }

    /// Removes a listener by id; returns `true` when one was registered.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::LockPoisoned`] if the listener lock is poisoned.
    pub fn remove_listener(&self, id: u64) -> Result<bool, RuntimeError> {
        let mut guard = self.listeners.lock().map_err(|_e| RuntimeError::LockPoisoned)?;
        let before = guard.len();
        guard.retain(|(listener_id, _)| *listener_id != id);
        Ok(guard.len() != before)
    }

    /// Atomically swaps the snapshot with `next` and notifies all registered listeners.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::LockPoisoned`] if internal locks are poisoned.
    pub fn apply_update(&self, next: T) -> Result<(), RuntimeError> {
        let arc_next = Arc::new(next);
        {
            let mut guard = self.snapshot.write().map_err(|_e| RuntimeError::LockPoisoned)?;
            *guard = Arc::clone(&arc_next);
        }
        let listeners: ListenerList<T> = {
            let guard = self.listeners.lock().map_err(|_e| RuntimeError::LockPoisoned)?;
            guard.clone()
        };
        for (_id, listener) in listeners {
            listener(&arc_next);
        }
        Ok(())
    }
}

impl<T: Send + Sync + 'static + PartialEq> LiveConfig<T> {
    /// Pulls one payload from `source`, parses it, and applies it when changed.
    ///
    /// Returns `true` when the snapshot was replaced (listeners notified).
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError`] when the source cannot be read, parsing
    /// fails, or a lock is poisoned.
    pub fn poll_from(
        &self,
        source: &dyn ConfigSourcePort,
        parse: impl Fn(&str) -> Result<T, RuntimeError>,
    ) -> Result<bool, RuntimeError> {
        let raw = source.load_raw()?;
        let next = parse(&raw)?;
        let changed = self.snapshot().is_ok_and(|current| *current != next);
        if changed {
            self.apply_update(next)?;
        }
        Ok(changed)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::LiveConfig;

    #[test]
    fn live_config_updates_snapshot_and_notifies_listeners() {
        let center = LiveConfig::new(10_usize);
        let seen = Arc::new(AtomicUsize::new(0));
        let seen_c = Arc::clone(&seen);
        center
            .add_listener(Arc::new(move |val: &usize| {
                seen_c.store(*val, Ordering::SeqCst);
            }))
            .expect("listener");

        assert_eq!(*center.snapshot().expect("snap"), 10);
        center.apply_update(42).expect("update");
        assert_eq!(*center.snapshot().expect("snap2"), 42);
        assert_eq!(seen.load(Ordering::SeqCst), 42);
    }

    #[test]
    fn remove_listener_stops_notifications_and_poll_from_applies_changes() {
        use super::{LiveConfig, ConfigSourcePort};
        use crate::RuntimeError;

        struct StaticSource(String);

        impl ConfigSourcePort for StaticSource {
            fn load_raw(&self) -> Result<String, RuntimeError> {
                Ok(self.0.clone())
            }
        }

        let center = LiveConfig::new(1_usize);
        let seen = Arc::new(AtomicUsize::new(0));
        let seen_c = Arc::clone(&seen);
        let id = center
            .add_listener(Arc::new(move |val: &usize| {
                seen_c.store(*val, Ordering::SeqCst);
            }))
            .expect("listener");
        assert!(center.remove_listener(id).expect("remove"), "listener was registered");
        center.apply_update(2).expect("update");
        assert_eq!(seen.load(Ordering::SeqCst), 0, "removed listener must not fire");

        let source = StaticSource(String::from("3"));
        let parse = |raw: &str| match raw.trim().parse::<usize>() {
            Ok(value) => Ok(value),
            Err(_err) => Err(RuntimeError::IoError),
        };
        assert!(center.poll_from(&source, parse).expect("poll"), "changed payload applies");
        assert_eq!(*center.snapshot().expect("snap"), 3);
        assert!(!center.poll_from(&source, parse).expect("poll again"), "unchanged payload is a no-op");
    }
}
