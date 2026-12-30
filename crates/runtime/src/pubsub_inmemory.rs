//! In-memory reference [`PubSubPort`]: the conformance double for
//! the typed bus layer and consumer adapter writers.
//!
//! Semantics: publish appends; pull moves up to `max` messages to
//! an in-flight set with a visibility deadline (expired claims
//! become available again, in original order); ack removes the
//! claim forever (an acked id is never delivered again); nack
//! returns the message to the front of its topic queue. Pull does
//! not wait (the wait budget is accepted and ignored — available
//! messages return immediately).

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use orion_contracts::{BoxFuture, BusMessage, DomainError, ErrorKind, PubSubPort};

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
}

#[derive(Debug, Clone)]
struct Stored {
    seq: u64,
    message: BusMessage,
}

#[derive(Debug, Default)]
struct Inner {
    queues: BTreeMap<String, VecDeque<Stored>>,
    inflight: BTreeMap<String, (String, Stored, u64)>,
    seq: u64,
}

/// In-memory [`PubSubPort`] reference implementation.
///
/// # Examples
///
/// ```
/// use std::future::Future;
/// use std::task::{Context, Poll, Waker};
///
/// use orion_contracts::PubSubPort;
/// use orion_runtime::InMemoryPubSub;
///
/// let mut future = Box::pin(async {
///     let bus = InMemoryPubSub::new();
///     bus.publish("orders", b"one").await.expect("publishes");
///     let pulled = bus.pull("orders", 4, 0).await.expect("pulls");
///     assert_eq!(pulled.len(), 1);
///     bus.ack("orders", &pulled[0].id).await.expect("acks");
///     assert!(bus.pull("orders", 4, 0).await.expect("pulls").is_empty());
/// });
/// let waker = Waker::noop();
/// let mut context = Context::from_waker(waker);
/// match future.as_mut().poll(&mut context) {
///     Poll::Ready(()) => {}
///     Poll::Pending => panic!("reference futures are immediately ready"),
/// }
/// ```
pub struct InMemoryPubSub {
    inner: Mutex<Inner>,
    fail_publishes: AtomicBool,
    visibility_ms: u64,
}

impl std::fmt::Debug for InMemoryPubSub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InMemoryPubSub")
            .field("visibility_ms", &self.visibility_ms)
            .field("fail_publishes", &self.fail_publishes.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl Default for InMemoryPubSub {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryPubSub {
    /// Creates an empty bus with a 30-second visibility timeout.
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(Inner::default()),
            fail_publishes: AtomicBool::new(false),
            visibility_ms: 30_000,
        }
    }

    /// Sets the visibility timeout for pulled-but-unacked messages.
    #[must_use]
    pub const fn with_visibility_ms(mut self, visibility_ms: u64) -> Self {
        self.visibility_ms = if visibility_ms == 0 { 1 } else { visibility_ms };
        self
    }

    /// Injects publish failures (broker-down simulation for tests).
    pub fn deny_publishes(&self) {
        self.fail_publishes.store(true, Ordering::Relaxed);
    }

    /// Restores publish permission after [`Self::deny_publishes`].
    pub fn allow_publishes(&self) {
        self.fail_publishes.store(false, Ordering::Relaxed);
    }

    /// Number of queued (available) messages on `topic`.
    ///
    /// Poison policy: fallible operations fail `PUBSUB_LOCK` after
    /// poisoning; this infallible observer recovers the guard.
    #[must_use]
    pub fn pending_len(&self, topic: &str) -> usize {
        match self.inner.lock() {
            Ok(guard) => guard.queues.get(topic).map_or(0, VecDeque::len),
            Err(poisoned) => poisoned
                .into_inner()
                .queues
                .get(topic)
                .map_or(0, VecDeque::len),
        }
    }

    /// Number of pulled-but-unacked messages across topics.
    #[must_use]
    pub fn inflight_len(&self) -> usize {
        match self.inner.lock() {
            Ok(guard) => guard.inflight.len(),
            Err(poisoned) => poisoned.into_inner().inflight.len(),
        }
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Inner>, DomainError> {
        self.inner.lock().map_err(|_poisoned| {
            DomainError::new(ErrorKind::Internal, "PUBSUB_LOCK", "pubsub lock poisoned")
        })
    }

    fn requeue_expired(inner: &mut Inner, topic: &str, now: u64) {
        let mut expired: Vec<(String, Stored)> = inner
            .inflight
            .iter()
            .filter(|(_, (owner, _, deadline))| *owner == topic && now >= *deadline)
            .map(|(id, (_, stored, _))| (id.clone(), stored.clone()))
            .collect();
        if expired.is_empty() {
            return;
        }
        expired.sort_by_key(|(_, stored)| stored.seq);
        for (id, _) in &expired {
            inner.inflight.remove(id);
        }
        let queue = inner.queues.entry(topic.to_string()).or_default();
        for (_, stored) in expired.into_iter().rev() {
            queue.push_front(stored);
        }
    }

    fn enqueue(
        &self,
        topic: &str,
        payload: &[u8],
        headers: &std::collections::BTreeMap<String, String>,
    ) -> Result<(), DomainError> {
        if self.fail_publishes.load(Ordering::Relaxed) {
            return Err(DomainError::new(
                ErrorKind::Unavailable,
                "PUBSUB_DOWN",
                "broker unavailable",
            ));
        }
        let mut inner = self.lock()?;
        inner.seq = inner.seq.saturating_add(1);
        let seq = inner.seq;
        let message = BusMessage::new(
            format!("m-{seq}"),
            topic.to_string(),
            payload.to_vec(),
        )
        .with_headers(headers.clone());
        inner
            .queues
            .entry(topic.to_string())
            .or_default()
            .push_back(Stored { seq, message });
        Ok(())
    }
}

impl PubSubPort for InMemoryPubSub {
    fn publish<'a>(
        &'a self,
        topic: &'a str,
        payload: &'a [u8],
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async move {
            self.enqueue(topic, payload, &std::collections::BTreeMap::new())
        })
    }

    fn publish_with_headers<'a>(
        &'a self,
        topic: &'a str,
        payload: &'a [u8],
        headers: &'a std::collections::BTreeMap<String, String>,
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async move { self.enqueue(topic, payload, headers) })
    }

    fn pull<'a>(
        &'a self,
        topic: &'a str,
        max: usize,
        wait_ms: u64,
    ) -> BoxFuture<'a, Result<Vec<BusMessage>, DomainError>> {
        Box::pin(async move {
            let _ = wait_ms;
            let mut inner = self.lock()?;
            let now = now_ms();
            Self::requeue_expired(&mut inner, topic, now);
            let deadline = now.saturating_add(self.visibility_ms);
            let mut batch: Vec<Stored> = Vec::new();
            if let Some(queue) = inner.queues.get_mut(topic) {
                for _ in 0..max {
                    let Some(stored) = queue.pop_front() else {
                        break;
                    };
                    batch.push(stored);
                }
            }
            let mut pulled = Vec::with_capacity(batch.len());
            for stored in batch {
                inner.inflight.insert(
                    stored.message.id.clone(),
                    (topic.to_string(), stored.clone(), deadline),
                );
                pulled.push(stored.message);
            }
            Ok(pulled)
        })
    }

    fn ack<'a>(&'a self, topic: &'a str, id: &'a str) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async move {
            let mut inner = self.lock()?;
            if matches!(inner.inflight.get(id), Some((owner, _, _)) if owner == topic) {
                inner.inflight.remove(id);
            }
            Ok(())
        })
    }

    fn nack<'a>(&'a self, topic: &'a str, id: &'a str) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async move {
            let mut inner = self.lock()?;
            let claimed = matches!(inner.inflight.get(id), Some((owner, _, _)) if owner == topic);
            if !claimed {
                return Err(DomainError::new(
                    ErrorKind::NotFound,
                    "PUBSUB_MESSAGE_UNKNOWN",
                    "message is not in flight on this topic",
                ));
            }
            let Some((_, stored, _)) = inner.inflight.remove(id) else {
                return Err(DomainError::new(
                    ErrorKind::NotFound,
                    "PUBSUB_MESSAGE_UNKNOWN",
                    "message is not in flight on this topic",
                ));
            };
            inner.queues.entry(topic.to_string()).or_default().push_front(stored);
            Ok(())
        })
    }
}
