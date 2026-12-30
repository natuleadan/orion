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

/// Opaque subscription identifier returned by [`TopicBus::subscribe_with_handle`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SubscriptionId(u64);

impl SubscriptionId {
    /// Returns the numeric identifier.
    #[must_use]
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

struct Subscriber {
    id: SubscriptionId,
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
    next_sub_id: u64,
}

impl Default for TopicBus {
    fn default() -> Self {
        Self::new(1_024)
    }
}

impl TopicBus {
 /// Creates a [`TopicBus`] with a bounded DLQ size of `max_dlq`.
    pub fn new(max_dlq: usize) -> Self {
        Self {
            published: VecDeque::new(),
            dlq: VecDeque::new(),
            subscribers: Vec::new(),
            max_dlq: max_dlq.max(1),
            max_published: 1_024,
            shutting_down: false,
            next_sub_id: 1,
        }
    }

    /// Configures the maximum number of retained published events (`>= 1`).
    #[must_use]
    pub fn with_max_retained(mut self, max_retained: usize) -> Self {
        self.max_published = max_retained.max(1);
        self
    }

 /// Registers a buffered subscriber for `topic` and returns its [`SubscriptionId`].
    pub fn subscribe_with_handle(
        &mut self,
        name: impl Into<String>,
        topic: impl Into<String>,
        capacity: usize,
        policy: SlowConsumerPolicy,
    ) -> SubscriptionId {
        let id = SubscriptionId(self.next_sub_id);
        self.next_sub_id = self.next_sub_id.saturating_add(1);
        self.subscribers.push(Subscriber {
            id,
            name: name.into(),
            topic: topic.into(),
            policy,
            capacity: capacity.max(1),
            inbox: VecDeque::new(),
            handler: None,
        });
        id
    }

    /// Registers a buffered subscriber matching hierarchical wildcard patterns
    /// (`*` = one segment, `**` = zero or more dot-delimited segments).
    pub fn subscribe_pattern(
        &mut self,
        name: impl Into<String>,
        pattern: impl Into<String>,
        capacity: usize,
        policy: SlowConsumerPolicy,
    ) -> SubscriptionId {
        let id = SubscriptionId(self.next_sub_id);
        self.next_sub_id = self.next_sub_id.saturating_add(1);
        self.subscribers.push(Subscriber {
            id,
            name: name.into(),
            topic: pattern.into(),
            policy,
            capacity: capacity.max(1),
            inbox: VecDeque::new(),
            handler: None,
        });
        id
    }

 /// Registers a buffered subscriber for `topic` with a bounded `capacity` and [`SlowConsumerPolicy`].
    pub fn subscribe(
        &mut self,
        name: impl Into<String>,
        topic: impl Into<String>,
        capacity: usize,
        policy: SlowConsumerPolicy,
    ) {
        let _ = self.subscribe_with_handle(name, topic, capacity, policy);
    }

 /// Registers an inline callback subscriber with `catch_unwind` isolation and returns its handle.
    pub fn subscribe_handler_with_handle<F>(
        &mut self,
        name: impl Into<String>,
        topic: impl Into<String>,
        handler: F,
    ) -> SubscriptionId
    where
        F: Fn(&BusEvent) -> Result<(), String> + Send + Sync + 'static,
    {
        let id = SubscriptionId(self.next_sub_id);
        self.next_sub_id = self.next_sub_id.saturating_add(1);
        self.subscribers.push(Subscriber {
            id,
            name: name.into(),
            topic: topic.into(),
            policy: SlowConsumerPolicy::DropOldest,
            capacity: 64,
            inbox: VecDeque::new(),
            handler: Some(Arc::new(handler)),
        });
        id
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
        let _ = self.subscribe_handler_with_handle(name, topic, handler);
    }

    /// Removes the subscriber identified by `id`, returning `true` when found.
    pub fn unsubscribe(&mut self, id: SubscriptionId) -> bool {
        let before = self.subscribers.len();
        self.subscribers.retain(|sub| sub.id != id);
        self.subscribers.len() != before
    }

    /// Returns the number of active subscribers registered on this bus.
    #[must_use]
    pub fn subscriber_count(&self) -> usize {
        self.subscribers.len()
    }

 /// Returns the error that would block `topic`, without mutating state.
 #[must_use]
 pub fn publish_blocker(&self, topic: &str) -> Option<RuntimeError> {
     if self.shutting_down {
         return Some(RuntimeError::ShutdownTriggered);
     }
     if self
         .subscribers
         .iter()
         .any(|sub| Self::matches_topic(sub, topic) && Self::is_block_full(sub))
     {
         return Some(RuntimeError::QueueFull);
     }
     None
 }

 fn matches_topic(sub: &Subscriber, topic: &str) -> bool {
     sub.topic == topic || sub.topic == "*" || matches_topic_pattern(&sub.topic, topic)
 }

 fn is_block_full(sub: &Subscriber) -> bool {
     sub.policy == SlowConsumerPolicy::Block && sub.inbox.len() >= sub.capacity
 }

 /// Publishes an event to matching subscribers, isolating subscriber errors/panics into the DLQ.
 ///
 /// # Errors
 ///
 /// Returns [`RuntimeError::ShutdownTriggered`] after shutdown or [`RuntimeError::QueueFull`]
 /// if a subscriber uses [`SlowConsumerPolicy::Block`] and is full.
    pub fn publish(&mut self, topic: impl Into<String>, payload: &[u8]) -> Result<(), RuntimeError> {
        let topic_str = topic.into();
        if let Some(blocker) = self.publish_blocker(&topic_str) {
            return Err(blocker);
        }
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
            if !Self::matches_topic(sub, &topic_str) {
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

    /// Drains all entries currently held in the bounded dead-letter queue.
    pub fn drain_failed(&mut self) -> Vec<(String, Vec<u8>)> {
        self.dlq.drain(..).collect()
    }

    /// Returns a snapshot of retained published events in FIFO order.
    #[must_use]
    pub fn retained_events(&self) -> Vec<BusEvent> {
        self.published.iter().cloned().collect()
    }

    /// Returns retained published events matching `topic` in FIFO order.
    #[must_use]
    pub fn retained_for_topic(&self, topic: &str) -> Vec<BusEvent> {
        self.published
            .iter()
            .filter(|event| event.topic == topic)
            .cloned()
            .collect()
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

const MAX_TOPIC_SEGMENTS: usize = 64;

/// Matches dot-delimited hierarchical topic patterns (`*` = one segment, `**` = zero or more).
///
/// Linear-bounded DP without regex (immune to `ReDoS`); patterns/topics exceeding 64 segments
/// fall back to exact equality.
#[must_use]
pub fn matches_topic_pattern(pattern: &str, topic: &str) -> bool {
    if pattern == topic || pattern == "**" {
        return true;
    }
    if pattern == "*" {
        return !topic.is_empty() && !topic.contains('.');
    }
    let pat_segs: Vec<&str> = pattern.split('.').collect();
    let top_segs: Vec<&str> = topic.split('.').collect();
    if pat_segs.len() > MAX_TOPIC_SEGMENTS || top_segs.len() > MAX_TOPIC_SEGMENTS {
        return pattern == topic;
    }
    let n = top_segs.len();
    let mut prev = vec![false; n + 1];
    let mut curr = vec![false; n + 1];
    prev[0] = true;
    for p in pat_segs {
        curr.fill(false);
        if p == "**" {
            curr[0] = prev[0];
            for j in 1..=n {
                curr[j] = prev[j] || curr[j - 1];
            }
        } else {
            for j in 1..=n {
                if prev[j - 1] && (p == "*" && !top_segs[j - 1].is_empty() || p == top_segs[j - 1]) {
                    curr[j] = true;
                }
            }
        }
        core::mem::swap(&mut prev, &mut curr);
    }
    prev[n]
}

#[cfg(test)]
mod wildcard_tests {
    use super::{SlowConsumerPolicy, TopicBus, matches_topic_pattern};

    #[test]
    fn hierarchical_wildcard_pattern_matches_segments_accurately() {
        assert!(matches_topic_pattern("order.*", "order.created"));
        assert!(!matches_topic_pattern("order.*", "order.item.added"));
        assert!(matches_topic_pattern("order.**", "order"));
        assert!(matches_topic_pattern("order.**", "order.created"));
        assert!(matches_topic_pattern("order.**", "order.item.added"));
        assert!(matches_topic_pattern("*.failed", "payment.failed"));
        assert!(!matches_topic_pattern("*.failed", "a.b.failed"));

        let mut bus = TopicBus::new(16);
        let _ = bus.subscribe_pattern("s1", "order.*", 8, SlowConsumerPolicy::DropNewest);
        bus.publish("order.created", b"1").expect("pub1");
        bus.publish("order.item.added", b"2").expect("pub2");
        assert_eq!(bus.poll_subscriber("s1").len(), 1);
    }
}
