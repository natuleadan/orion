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
    max_attempts: Option<u32>,
    dead_letters: Arc<Mutex<Vec<QueueMessage>>>,
}

impl InMemoryDistributedQueue {
    /// Creates an empty queue.
    #[must_use]
    pub fn new() -> Self {
        Self {
            topics: Arc::new(Mutex::new(BTreeMap::new())),
            sequence: Arc::new(AtomicU64::new(0)),
            max_attempts: None,
            dead_letters: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Bounds delivery attempts before moving exhausted messages to the DLQ.
    #[must_use]
    pub const fn with_max_attempts(mut self, max_attempts: u32) -> Self {
        self.max_attempts = Some(max_attempts);
        self
    }

    /// Drains all messages moved to the dead-letter queue.
    #[must_use]
    pub fn drain_failed(&self) -> Vec<QueueMessage> {
        self.dead_letters
            .lock()
            .map_or_else(|_| Vec::new(), |mut dlq| core::mem::take(&mut *dlq))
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
            while let Some(pos) = queue.iter().position(|entry| entry.visible_at_ms <= now_ms) {
                if let Some(limit) = self.max_attempts
                    && queue[pos].message.attempts >= limit
                {
                    let dead = queue.remove(pos).expect("index valid");
                    if let Ok(mut dlq) = self.dead_letters.lock() {
                        dlq.push(dead.message);
                    }
                    continue;
                }
                let stored = &mut queue[pos];
                stored.message.attempts += 1;
                stored.visible_at_ms = now_ms.saturating_add(visibility_ms);
                return Ok(Some(stored.message.clone()));
            }
            Ok(None)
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

    #[tokio::test]
    async fn exhausted_attempts_move_message_to_dlq() {
        let queue = InMemoryDistributedQueue::new().with_max_attempts(2);
        let first = queue.enqueue("jobs", b"bad").await.expect("enqueue bad");
        let second = queue.enqueue("jobs", b"good").await.expect("enqueue good");

        let m1 = queue.reserve("jobs", 10, 50).await.expect("r1").expect("msg1");
        assert_eq!(m1.id, first);
        assert_eq!(m1.attempts, 1);
        queue.nack(&first, 10).await.expect("nack1");

        let m2 = queue.reserve("jobs", 20, 50).await.expect("r2").expect("msg1 again");
        assert_eq!(m2.id, first);
        assert_eq!(m2.attempts, 2);
        queue.nack(&first, 20).await.expect("nack2");

        let next = queue.reserve("jobs", 30, 50).await.expect("r3").expect("msg2 after dlq");
        assert_eq!(next.id, second, "exhausted message moved to DLQ and skipped");
        let dlq = queue.drain_failed();
        assert_eq!(dlq.len(), 1);
        assert_eq!(dlq[0].id, first);
        assert_eq!(dlq[0].attempts, 2);
        assert!(queue.drain_failed().is_empty(), "drain empties DLQ");
    }
}
