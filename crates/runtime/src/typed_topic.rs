//! Typed in-process broadcast bus with bounded per-subscriber queues and DLQ.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, Weak};

use crate::events::SlowConsumerPolicy;

/// Bounded typed broadcast bus: one publish fans out to every live subscriber.
pub struct TypedTopicBus<E> {
    capacity: usize,
    policy: SlowConsumerPolicy,
    dlq_cap: usize,
    subscribers: Mutex<Vec<Weak<Mutex<VecDeque<E>>>>>,
    dlq: Mutex<VecDeque<E>>,
}

impl<E> std::fmt::Debug for TypedTopicBus<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TypedTopicBus")
            .field("capacity", &self.capacity)
            .field("policy", &self.policy)
            .field("subscribers", &self.subscribers.lock().map_or(0, |s| s.len()))
            .finish_non_exhaustive()
    }
}

impl<E> TypedTopicBus<E> {
    /// Creates a bus with queue capacity `capacity` (`0` clamps to `1`) and policy.
    #[must_use]
    pub fn new(capacity: usize, policy: SlowConsumerPolicy) -> Self {
        Self {
            capacity: capacity.max(1),
            policy,
            dlq_cap: 256,
            subscribers: Mutex::new(Vec::new()),
            dlq: Mutex::new(VecDeque::new()),
        }
    }

    /// Registers a typed subscriber and returns its queue handle.
    #[must_use]
    pub fn subscribe(&self) -> TypedSubscription<E> {
        let queue = Arc::new(Mutex::new(VecDeque::new()));
        if let Ok(mut subscribers) = self.subscribers.lock() {
            subscribers.retain(|weak| weak.strong_count() > 0);
            subscribers.push(Arc::downgrade(&queue));
        }
        TypedSubscription { queue }
    }

    /// Publishes `event` to every subscriber without blocking on slow consumers.
    pub fn publish(&self, event: E) -> usize
    where
        E: Clone,
    {
        let mut delivered = 0_usize;
        let Ok(mut subscribers) = self.subscribers.lock() else {
            return 0;
        };
        subscribers.retain(|weak| {
            let Some(queue) = weak.upgrade() else {
                return false;
            };
            let Ok(mut queue) = queue.lock() else {
                return false;
            };
            if queue.len() >= self.capacity {
                match self.policy {
                    SlowConsumerPolicy::DropNewest => return true,
                    SlowConsumerPolicy::DropOldest => {
                        let _ = queue.pop_front();
                        queue.push_back(event.clone());
                        delivered += 1;
                        return true;
                    }
                    SlowConsumerPolicy::Block => {
                        // Bounded queues never block the emitter: overflow is dead-lettered.
                        if let Ok(mut dlq) = self.dlq.lock() {
                            if dlq.len() == self.dlq_cap {
                                let _ = dlq.pop_front();
                            }
                            dlq.push_back(event.clone());
                        }
                        return true;
                    }
                }
            }
            queue.push_back(event.clone());
            delivered += 1;
            true
        });
        delivered
    }

    /// Drains queued dead-letter events.
    pub fn drain_dlq(&self) -> Vec<E> {
        self.dlq
            .lock()
            .map(|mut dlq| dlq.drain(..).collect())
            .unwrap_or_default()
    }
}

/// One typed subscriber queue; dropping it detaches the subscriber.
pub struct TypedSubscription<E> {
    queue: Arc<Mutex<VecDeque<E>>>,
}

impl<E> std::fmt::Debug for TypedSubscription<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TypedSubscription").field("len", &self.len()).finish()
    }
}

impl<E> TypedSubscription<E> {
    /// Drains all currently queued events in FIFO order.
    pub fn drain(&self) -> Vec<E> {
        self.queue
            .lock()
            .map(|mut queue| queue.drain(..).collect())
            .unwrap_or_default()
    }

    /// Returns the number of queued events.
    #[must_use]
    pub fn len(&self) -> usize {
        self.queue.lock().map_or(0, |queue| queue.len())
    }

    /// Returns whether no events are queued.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
