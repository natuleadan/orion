//! Push watch port: sources deliver change events to bounded receivers.
//!
//! The concrete watch client (lease, reconnect, transport) is consumer code;
//! this module only fixes the port, an in-memory reference source, and pump
//! helpers feeding [`crate::LiveConfig`].

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Condvar, Mutex, RwLock, Weak};
use std::time::Duration;

use crate::live_config::LiveConfig;
use crate::error::RuntimeError;

/// One change notification delivered by a watch source.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum WatchEvent<T> {
    /// The topic value was replaced with the carried snapshot.
    Updated(T),
    /// The topic was removed; queued events remain readable until drained.
    Removed,
}

#[derive(Debug)]
struct WatchQueue<T> {
    queue: Mutex<VecDeque<WatchEvent<T>>>,
    ready: Condvar,
    capacity: usize,
}

impl<T> WatchQueue<T> {
    fn new(capacity: usize) -> Self {
        Self {
            queue: Mutex::new(VecDeque::new()),
            ready: Condvar::new(),
            capacity: capacity.max(1),
        }
    }

    fn push(&self, event: WatchEvent<T>) -> Result<(), RuntimeError> {
        {
            let mut guard = self.queue.lock().map_err(|_poison| RuntimeError::LockPoisoned)?;
            while guard.len() >= self.capacity {
                guard.pop_front();
            }
            guard.push_back(event);
        }
        self.ready.notify_all();
        Ok(())
    }

    fn try_recv(&self) -> Result<Option<WatchEvent<T>>, RuntimeError> {
        let mut guard = self.queue.lock().map_err(|_poison| RuntimeError::LockPoisoned)?;
        Ok(guard.pop_front())
    }

    fn recv_timeout(&self, timeout: Duration) -> Result<Option<WatchEvent<T>>, RuntimeError> {
        let deadline = std::time::Instant::now() + timeout;
        let mut guard = self.queue.lock().map_err(|_poison| RuntimeError::LockPoisoned)?;
        loop {
            if let Some(event) = guard.pop_front() {
                return Ok(Some(event));
            }
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return Ok(None);
            }
            let (next, _timeout) = self
                .ready
                .wait_timeout(guard, remaining)
                .map_err(|_poison| RuntimeError::LockPoisoned)?;
            guard = next;
        }
    }

    fn pending(&self) -> Result<usize, RuntimeError> {
        Ok(self.queue.lock().map_err(|_poison| RuntimeError::LockPoisoned)?.len())
    }
}

/// Receiving end of one watch subscription.
#[derive(Debug)]
pub struct WatchReceiver<T> {
    queue: Arc<WatchQueue<T>>,
}

impl<T> WatchReceiver<T> {
    /// Returns the oldest queued event without blocking.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::LockPoisoned`] if the queue lock is poisoned.
    pub fn try_recv(&self) -> Result<Option<WatchEvent<T>>, RuntimeError> {
        self.queue.try_recv()
    }

    /// Waits up to `timeout` for the oldest queued event.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::LockPoisoned`] if the queue lock is poisoned.
    pub fn recv_timeout(&self, timeout: Duration) -> Result<Option<WatchEvent<T>>, RuntimeError> {
        self.queue.recv_timeout(timeout)
    }

    /// Returns how many events are queued for this receiver.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::LockPoisoned`] if the queue lock is poisoned.
    pub fn pending_count(&self) -> Result<usize, RuntimeError> {
        self.queue.pending()
    }

    /// Returns `true` when no event is queued.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::LockPoisoned`] if the queue lock is poisoned.
    pub fn is_empty(&self) -> Result<bool, RuntimeError> {
        Ok(self.pending_count()? == 0)
    }
}

/// Push source port for configuration and discovery change streams.
///
/// Implementations own the concrete watch client; subscribers only see
/// bounded receivers, so a slow consumer drops its oldest events instead of
/// blocking the source.
pub trait WatchSourcePort<T>: Send + Sync {
    /// Subscribes to `topic`, creating the stream when absent.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::LockPoisoned`] if an internal lock is poisoned.
    fn subscribe(&self, topic: &str) -> Result<WatchReceiver<T>, RuntimeError>;
}

#[derive(Debug)]
struct WatchInner<T> {
    topics: RwLock<BTreeMap<String, Vec<Weak<WatchQueue<T>>>>>,
    capacity: usize,
}

/// In-memory reference [`WatchSourcePort`] with per-receiver bounded queues.
///
/// Clone-cheap: clones share the same topic registry.
#[derive(Debug, Clone)]
pub struct InMemoryWatchSource<T> {
    inner: Arc<WatchInner<T>>,
}

impl<T> Default for InMemoryWatchSource<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> InMemoryWatchSource<T> {
    /// Creates a source whose receivers queue up to 64 events each.
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(64)
    }

    /// Creates a source with the given per-receiver queue capacity (minimum 1).
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            inner: Arc::new(WatchInner {
                topics: RwLock::new(BTreeMap::new()),
                capacity: capacity.max(1),
            }),
        }
    }

    /// Publishes `value` as the new snapshot of `topic` to every live receiver.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::LockPoisoned`] if an internal lock is poisoned.
    pub fn publish(&self, topic: &str, value: &T) -> Result<usize, RuntimeError>
    where
        T: Clone,
    {
        self.deliver(topic, &WatchEvent::Updated(value.clone()))
    }

    /// Publishes a removal of `topic`; queued events stay readable until drained.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::LockPoisoned`] if an internal lock is poisoned.
    pub fn remove(&self, topic: &str) -> Result<usize, RuntimeError>
    where
        T: Clone,
    {
        self.deliver(topic, &WatchEvent::Removed)
    }

    fn deliver(&self, topic: &str, event: &WatchEvent<T>) -> Result<usize, RuntimeError>
    where
        T: Clone,
    {
        let queues: Vec<Arc<WatchQueue<T>>> = {
            let mut guard = self.inner.topics.write().map_err(|_poison| RuntimeError::LockPoisoned)?;
            let Some(subscribers) = guard.get_mut(topic) else {
                return Ok(0);
            };
            subscribers.retain(|weak| weak.strong_count() > 0);
            subscribers.iter().filter_map(Weak::upgrade).collect()
        };
        let mut delivered = 0_usize;
        for queue in &queues {
            queue.push(event.clone())?;
            delivered += 1;
        }
        Ok(delivered)
    }

    /// Returns the sorted topics that ever gained a subscriber.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::LockPoisoned`] if the registry lock is poisoned.
    pub fn topics(&self) -> Result<Vec<String>, RuntimeError> {
        let guard = self.inner.topics.read().map_err(|_poison| RuntimeError::LockPoisoned)?;
        Ok(guard.keys().cloned().collect())
    }

    /// Returns how many live receivers `topic` currently has.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::LockPoisoned`] if the registry lock is poisoned.
    pub fn subscriber_count(&self, topic: &str) -> Result<usize, RuntimeError> {
        let guard = self.inner.topics.read().map_err(|_poison| RuntimeError::LockPoisoned)?;
        Ok(guard
            .get(topic)
            .map_or(0, |subscribers| subscribers.iter().filter(|weak| weak.strong_count() > 0).count()))
    }
}

impl<T: Send + Sync> WatchSourcePort<T> for InMemoryWatchSource<T> {
    fn subscribe(&self, topic: &str) -> Result<WatchReceiver<T>, RuntimeError> {
        let queue = Arc::new(WatchQueue::new(self.inner.capacity));
        {
            let mut guard = self.inner.topics.write().map_err(|_poison| RuntimeError::LockPoisoned)?;
            // Purge topics whose receivers are all gone so ephemeral topic
            // churn cannot grow the registry without bound.
            guard.retain(|_name, subscribers| {
                subscribers.retain(|weak| weak.strong_count() > 0);
                !subscribers.is_empty()
            });
            guard.entry(String::from(topic)).or_default().push(Arc::downgrade(&queue));
        }
        Ok(WatchReceiver { queue })
    }
}

/// Drains every queued event of `receiver` into `consumer`, in order.
///
/// Returns how many events were handed to the consumer.
///
/// # Errors
///
/// Returns [`RuntimeError::LockPoisoned`] if the queue lock is poisoned.
pub fn drain_watch<T, F>(receiver: &WatchReceiver<T>, mut consumer: F) -> Result<usize, RuntimeError>
where
    F: FnMut(WatchEvent<T>),
{
    let mut drained = 0_usize;
    while let Some(event) = receiver.try_recv()? {
        consumer(event);
        drained += 1;
    }
    Ok(drained)
}

/// Applies every queued `Updated` event of `receiver` to `center`, in order.
///
/// Removals are observed but not applied (the center always holds a snapshot).
/// Returns how many updates were applied.
///
/// # Errors
///
/// Returns [`RuntimeError::LockPoisoned`] if a lock is poisoned.
pub fn pump_watch_to_live_config<T>(
    receiver: &WatchReceiver<T>,
    center: &LiveConfig<T>,
) -> Result<usize, RuntimeError>
where
    T: Clone + Send + Sync + 'static,
{
    let mut applied = 0_usize;
    while let Some(event) = receiver.try_recv()? {
        if let WatchEvent::Updated(value) = event {
            center.apply_update(value)?;
            applied += 1;
        }
    }
    Ok(applied)
}
