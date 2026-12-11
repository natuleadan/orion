//! Reference in-memory implementation of the distributed queue port.
//!
//! Semantics mirror a broker with visibility timeouts: `reserve`
//! leases the oldest visible message until `now + visibility`, an
//! expired lease becomes reservable again, `ack` deletes, and `nack`
//! makes the message immediately reservable. The clock is injected
//! (`now_ms` arguments), so behavior is deterministic in tests and
//! identical for a networked driver implementing the same port.

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use orion_contracts::{BoxFuture, DistributedQueuePort, DomainError, ErrorKind, QueueMessage};

#[derive(Debug)]
struct Stored {
    message: QueueMessage,
    visible_at_ms: u64,
}

/// In-memory [`DistributedQueuePort`] reference implementation.
#[derive(Debug, Default)]
pub struct InMemoryDistributedQueue {
    topics: Arc<Mutex<BTreeMap<String, VecDeque<Stored>>>>,
    sequence: Arc<AtomicU64>,
}

impl InMemoryDistributedQueue {
    /// Creates an empty queue.
    #[must_use]
    pub fn new() -> Self {
        Self { topics: Arc::new(Mutex::new(BTreeMap::new())), sequence: Arc::new(AtomicU64::new(0)) }
    }

    fn lock_topics(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, BTreeMap<String, VecDeque<Stored>>>, DomainError> {
        self.topics.lock().map_err(|_poisoned| {
            DomainError::new(ErrorKind::Internal, "QUEUE_LOCK", "distributed queue lock poisoned")
        })
    }
}

fn not_found() -> DomainError {
    DomainError::new(ErrorKind::NotFound, "QUEUE_MESSAGE_NOT_FOUND", "queue message not found")
}

impl DistributedQueuePort for InMemoryDistributedQueue {
    fn enqueue<'a>(
        &'a self,
        topic: &'a str,
        payload: &'a [u8],
    ) -> BoxFuture<'a, Result<String, DomainError>> {
        Box::pin(async move {
            let suffix = self.sequence.fetch_add(1, Ordering::Relaxed) + 1;
            let id = format!("{topic}-{suffix}");
            let stored = Stored {
                message: QueueMessage {
                    id: id.clone(),
                    topic: String::from(topic),
                    payload: payload.to_vec(),
                    attempts: 0,
                },
                visible_at_ms: 0,
            };
            self.lock_topics()
                .map_err(|_poisoned| DomainError::new(ErrorKind::Internal, "QUEUE_LOCK", "distributed queue lock poisoned"))?
                .entry(String::from(topic))
                .or_default()
                .push_back(stored);
            Ok(id)
        })
    }

    fn reserve<'a>(
        &'a self,
        topic: &'a str,
        now_ms: u64,
        visibility_ms: u64,
    ) -> BoxFuture<'a, Result<Option<QueueMessage>, DomainError>> {
        Box::pin(async move {
            let mut topics = self.lock_topics()?;
            let Some(queue) = topics.get_mut(topic) else { return Ok(None) };
            let Some(stored) = queue.iter_mut().find(|entry| entry.visible_at_ms <= now_ms) else {
                return Ok(None);
            };
            stored.message.attempts += 1;
            stored.visible_at_ms = now_ms.saturating_add(visibility_ms);
            Ok(Some(stored.message.clone()))
        })
    }

    fn ack<'a>(&'a self, message_id: &'a str) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async move {
            let mut topics = self.lock_topics()?;
            for queue in topics.values_mut() {
                if let Some(position) =
                    queue.iter().position(|entry| entry.message.id == message_id)
                {
                    queue.remove(position);
                    return Ok(());
                }
            }
            Err(not_found())
        })
    }

    fn nack<'a>(&'a self, message_id: &'a str, now_ms: u64) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async move {
            let mut topics = self.lock_topics()?;
            for queue in topics.values_mut() {
                if let Some(stored) =
                    queue.iter_mut().find(|entry| entry.message.id == message_id)
                {
                    stored.visible_at_ms = now_ms;
                    return Ok(());
                }
            }
            Err(not_found())
        })
    }
}

#[cfg(test)]
mod tests {
    use orion_contracts::DistributedQueuePort as _;

    use super::InMemoryDistributedQueue;

    #[tokio::test]
    async fn reserve_ack_and_visibility_expiry_follow_broker_semantics() {
        let queue = InMemoryDistributedQueue::new();
        let first = queue.enqueue("jobs", b"one").await.expect("enqueue one");
        let second = queue.enqueue("jobs", b"two").await.expect("enqueue two");
        assert_ne!(first, second, "message ids are unique");

        let leased = queue.reserve("jobs", 1_000, 500).await.expect("reserve").expect("a lease");
        assert_eq!(leased.id, first, "oldest visible message leased first");
        assert_eq!(leased.attempts, 1, "first reserve counts one attempt");

        let next = queue.reserve("jobs", 1_499, 500).await.expect("reserve within visibility");
        assert_eq!(next.expect("second message leases next").id, second, "leased message is skipped");
        assert!(
            queue.reserve("jobs", 1_499, 500).await.expect("reserve").is_none(),
            "both leased messages are invisible before expiry"
        );

        let redelivered = queue.reserve("jobs", 1_500, 500).await.expect("reserve after expiry").expect("expired lease reservable");
        assert_eq!(redelivered.id, first, "expired lease returns");
        assert_eq!(redelivered.attempts, 2, "redelivery counts a second attempt");

        queue.ack(&first).await.expect("ack removes the lease");
        assert!(queue.ack(&first).await.is_err(), "double ack is an explicit error");
        let after_ack = queue.reserve("jobs", 5_000, 500).await.expect("reserve after ack");
        assert_eq!(after_ack.expect("remaining message").id, second, "acked message never returns");
    }

    #[tokio::test]
    async fn nack_makes_the_message_immediately_reservable() {
        let queue = InMemoryDistributedQueue::new();
        let id = queue.enqueue("jobs", b"payload").await.expect("enqueue");
        let leased = queue.reserve("jobs", 100, 60_000).await.expect("reserve").expect("leased");
        assert_eq!(leased.id, id);
        assert!(
            queue.reserve("jobs", 100, 60_000).await.expect("reserve").is_none(),
            "leased message stays invisible"
        );
        queue.nack(&id, 100).await.expect("nack releases the lease");
        let again = queue.reserve("jobs", 100, 60_000).await.expect("reserve after nack");
        assert_eq!(again.expect("nacked message reservable").attempts, 2, "nack redelivery counts an attempt");
        assert!(queue.nack("missing", 100).await.is_err(), "nack of unknown id errors explicitly");
    }
}
