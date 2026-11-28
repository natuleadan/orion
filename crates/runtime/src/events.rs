//! Bounded `TopicBus` with slow-consumer policies, panic-isolated subscribers, and DLQ.

use std::collections::VecDeque;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use crate::error::RuntimeError;

/// Policy applied when a subscriber's bounded inbox is full.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum SlowConsumerPolicy {
    /// Reject or block the publish for that subscriber (`QueueFull`).
    Block,
    /// Evict the oldest unread message to make room for the newest.
    #[default]
    DropOldest,
    /// Discard the incoming message for that slow subscriber.
    DropNewest,
}

/// Event message delivered through [`TopicBus`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BusEvent {
    /// Topic name.
    pub topic: String,
    /// Event payload bytes.
    pub payload: Vec<u8>,
}

type SubscriberHandler = Arc<dyn Fn(&BusEvent) -> Result<(), String> + Send + Sync>;

struct Subscriber {
    name: String,
    topic: String,
    policy: SlowConsumerPolicy,
    capacity: usize,
    inbox: VecDeque<BusEvent>,
    handler: Option<SubscriberHandler>,
}

impl std::fmt::Debug for Subscriber {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Subscriber")
            .field("name", &self.name)
            .field("topic", &self.topic)
            .field("policy", &self.policy)
            .field("queued", &self.inbox.len())
            .finish_non_exhaustive()
    }
}

/// Bounded domain `TopicBus` with slow-consumer policies, panic isolation, and bounded DLQ.
#[derive(Debug)]
pub struct TopicBus {
    published: VecDeque<BusEvent>,
    dlq: VecDeque<(String, Vec<u8>)>,
    subscribers: Vec<Subscriber>,
    max_dlq: usize,
    max_published: usize,
    shutting_down: bool,
}

impl Default for TopicBus {
    fn default() -> Self {
        Self::new(1_024)
    }
}

impl TopicBus {
    /// Creates an [`TopicBus`] with a bounded DLQ size of `max_dlq`.
    pub fn new(max_dlq: usize) -> Self {
        Self {
            published: VecDeque::new(),
            dlq: VecDeque::new(),
            subscribers: Vec::new(),
            max_dlq: max_dlq.max(1),
            max_published: 1_024,
            shutting_down: false,
        }
    }

    /// Registers a buffered subscriber for `topic` with a bounded `capacity` and [`SlowConsumerPolicy`].
    pub fn subscribe(
        &mut self,
        name: impl Into<String>,
        topic: impl Into<String>,
        capacity: usize,
        policy: SlowConsumerPolicy,
    ) {
        self.subscribers.push(Subscriber {
            name: name.into(),
            topic: topic.into(),
            policy,
            capacity: capacity.max(1),
            inbox: VecDeque::new(),
            handler: None,
        });
    }

    /// Registers an inline callback subscriber executed with `catch_unwind` panic isolation.
    pub fn subscribe_handler<F>(
        &mut self,
        name: impl Into<String>,
        topic: impl Into<String>,
        handler: F,
    ) where
        F: Fn(&BusEvent) -> Result<(), String> + Send + Sync + 'static,
    {
        self.subscribers.push(Subscriber {
            name: name.into(),
            topic: topic.into(),
            policy: SlowConsumerPolicy::DropOldest,
            capacity: 64,
            inbox: VecDeque::new(),
            handler: Some(Arc::new(handler)),
        });
    }

    /// Publishes an event to matching subscribers, isolating subscriber errors/panics into the DLQ.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::ShutdownTriggered`] after shutdown or [`RuntimeError::QueueFull`]
    /// if a subscriber uses [`SlowConsumerPolicy::Block`] and is full.
    pub fn publish(&mut self, topic: impl Into<String>, payload: &[u8]) -> Result<(), RuntimeError> {
        if self.shutting_down {
            return Err(RuntimeError::ShutdownTriggered);
        }
        let topic_str = topic.into();
        let event = BusEvent {
            topic: topic_str.clone(),
            payload: payload.to_vec(),
        };
        if self.published.len() >= self.max_published {
            let _ = self.published.pop_front();
        }
        self.published.push_back(event.clone());

        let mut failed_deliveries: Vec<(String, Vec<u8>)> = Vec::new();
        for sub in &mut self.subscribers {
            if sub.topic != topic_str && sub.topic != "*" {
                continue;
            }
            if let Some(ref handler) = sub.handler {
                let outcome = catch_unwind(AssertUnwindSafe(|| handler(&event)));
                match outcome {
                    Ok(Ok(())) => {}
                    Ok(Err(_)) | Err(_) => {
                        failed_deliveries.push((topic_str.clone(), payload.to_vec()));
                    }
                }
                continue;
            }
            if sub.inbox.len() >= sub.capacity {
                match sub.policy {
                    SlowConsumerPolicy::Block => return Err(RuntimeError::QueueFull),
                    SlowConsumerPolicy::DropOldest => {
                        let _ = sub.inbox.pop_front();
                        sub.inbox.push_back(event.clone());
                    }
                    SlowConsumerPolicy::DropNewest => {}
                }
            } else {
                sub.inbox.push_back(event.clone());
            }
        }
        for (t, p) in failed_deliveries {
            self.push_dlq(t, p);
        }
        Ok(())
    }

    /// Drains buffered events for a named subscriber.
    pub fn poll_subscriber(&mut self, name: &str) -> Vec<BusEvent> {
        self.subscribers
            .iter_mut()
            .find(|s| s.name == name)
            .map(|s| s.inbox.drain(..).collect())
            .unwrap_or_default()
    }

    /// Records a failed event in the bounded dead-letter queue.
    pub fn push_dlq(&mut self, topic: impl Into<String>, payload: Vec<u8>) {
        if self.dlq.len() >= self.max_dlq {
            let _ = self.dlq.pop_front();
        }
        self.dlq.push_back((topic.into(), payload));
    }

    /// Returns the bounded dead-letter queue entries.
    pub fn dlq(&self) -> &VecDeque<(String, Vec<u8>)> {
        &self.dlq
    }

    /// Transitions the bus to shutdown and returns remaining buffered subscriber messages.
    pub fn shutdown_drain(&mut self) -> usize {
        self.shutting_down = true;
        let mut drained = 0_usize;
        for sub in &mut self.subscribers {
            drained += sub.inbox.len();
            sub.inbox.clear();
        }
        drained
    }
}
