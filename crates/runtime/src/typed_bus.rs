//! Typed producer/consumer layer over [`PubSubPort`].
//!
//! The port moves bytes; this layer restores the ergonomics of a
//! typed event module on top of it: producers serialize values,
//! consumers pull decoded messages and ack/nack them explicitly,
//! a push worker drains a topic with a sync handler, request-reply
//! correlates by envelope prefix with a bounded timeout, and
//! [`TypedKv`](crate::TypedKv) wraps a `CacheStore` with typed values. An optional
//! byte validator (for example a schema check from the codec
//! layer) can guard both directions. Publish failures optionally
//! land in the internal `TopicBus` DLQ before the typed error
//! propagates. The concrete broker connection stays consumer code;
//! [`InMemoryPubSub`](crate::InMemoryPubSub) is the reference.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
#[cfg(feature = "events")]
use std::sync::Mutex;
use std::time::{Duration, Instant};

use orion_contracts::{CancellationToken, DomainError, ErrorKind, PubSubPort};

#[cfg(feature = "events")]
use crate::events::TopicBus;

/// Serializer/deserializer seam for typed payloads.
///
/// # Panics
///
/// Implementations must not panic; callers in this module do not
/// isolate codec panics (handler panics in the push worker are
/// isolated, codec panics are not).
pub trait EventCodec<T>: Send + Sync {
    /// Serializes `value`.
    ///
    /// # Errors
    ///
    /// Reports a domain error when encoding fails.
    fn encode(&self, value: &T) -> Result<Vec<u8>, DomainError>;

    /// Deserializes `bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when the bytes are not a valid `T`.
    fn decode(&self, bytes: &[u8]) -> Result<T, DomainError>;
}

/// Identity codec for byte payloads (already-serialized envelopes).
#[derive(Debug, Default, Clone, Copy)]
pub struct BytesCodec;

impl EventCodec<Vec<u8>> for BytesCodec {
    fn encode(&self, value: &Vec<u8>) -> Result<Vec<u8>, DomainError> {
        Ok(value.clone())
    }

    fn decode(&self, bytes: &[u8]) -> Result<Vec<u8>, DomainError> {
        Ok(bytes.to_vec())
    }
}

/// Validates serialized payload bytes before publish/decode-use.
pub type PayloadValidator =
    Arc<dyn Fn(&[u8]) -> Result<(), DomainError> + Send + Sync>;

pub(crate) fn invalid(code: &'static str, message: &'static str) -> DomainError {
    DomainError::new(ErrorKind::InvalidInput, code, message)
}

/// Typed producer over a [`PubSubPort`].
pub struct TypedProducer<T> {
    port: Arc<dyn PubSubPort>,
    topic: String,
    codec: Arc<dyn EventCodec<T>>,
    validator: Option<PayloadValidator>,
    #[cfg(feature = "events")]
    dlq: Option<Arc<Mutex<TopicBus>>>,
}

impl<T> TypedProducer<T> {
    /// Creates a producer for `topic` using `codec`.
    #[must_use]
    pub fn new(port: Arc<dyn PubSubPort>, topic: impl Into<String>, codec: Arc<dyn EventCodec<T>>) -> Self {
        Self {
            port,
            topic: topic.into(),
            codec,
            validator: None,
            #[cfg(feature = "events")]
            dlq: None,
        }
    }

    /// Guards every outbound payload with `validator`.
    #[must_use]
    pub fn with_validator(mut self, validator: PayloadValidator) -> Self {
        self.validator = Some(validator);
        self
    }

    /// Records failed publishes in `dlq` before propagating the error.
    ///
    /// Recording is best-effort: if the DLQ lock is poisoned the
    /// recording is skipped, but the publish error still propagates.
    #[cfg(feature = "events")]
    #[must_use]
    pub fn with_dlq(mut self, dlq: Arc<Mutex<TopicBus>>) -> Self {
        self.dlq = Some(dlq);
        self
    }

    /// Serializes and publishes `value`.
    ///
    /// # Errors
    ///
    /// Returns the codec/validator error, or the port error
    /// (after recording the payload in the DLQ when configured).
    ///
    /// # Panics
    ///
    /// Codec and validator closures must not panic; panics
    /// propagate to the caller (nothing is isolated here).
    pub async fn publish(&self, value: &T) -> Result<(), DomainError> {
        let payload = self.codec.encode(value)?;
        if let Some(validator) = &self.validator {
            validator(&payload)?;
        }
        match self.port.publish(&self.topic, &payload).await {
            Ok(()) => Ok(()),
            Err(error) => {
                #[cfg(feature = "events")]
                if let Some(dlq) = &self.dlq
                    && let Ok(mut bus) = dlq.lock()
                {
                    bus.push_dlq(self.topic.clone(), payload);
                }
                Err(error)
            }
        }
    }
}

impl<T> std::fmt::Debug for TypedProducer<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TypedProducer").field("topic", &self.topic).finish_non_exhaustive()
    }
}

/// One decoded message with its ack handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypedMessage<T> {
    /// Connection message id (ack/nack handle).
    pub id: String,
    /// Origin topic.
    pub topic: String,
    /// Decoded value.
    pub value: T,
}

/// Typed pull consumer over a [`PubSubPort`].
pub struct TypedConsumer<T> {
    port: Arc<dyn PubSubPort>,
    topic: String,
    codec: Arc<dyn EventCodec<T>>,
    validator: Option<PayloadValidator>,
    poisoned: AtomicU64,
}

impl<T> TypedConsumer<T> {
    /// Creates a consumer for `topic` using `codec`.
    #[must_use]
    pub fn new(port: Arc<dyn PubSubPort>, topic: impl Into<String>, codec: Arc<dyn EventCodec<T>>) -> Self {
        Self {
            port,
            topic: topic.into(),
            codec,
            validator: None,
            poisoned: AtomicU64::new(0),
        }
    }

    /// Guards every inbound payload with `validator` before decoding.
    #[must_use]
    pub fn with_validator(mut self, validator: PayloadValidator) -> Self {
        self.validator = Some(validator);
        self
    }

    /// Messages dropped after validator/decode failure (acked, counted).
    #[must_use]
    pub fn poisoned_count(&self) -> u64 {
        self.poisoned.load(Ordering::Relaxed)
    }

    /// Pulls and decodes up to `max` messages from the topic.
    ///
    /// Messages stay unacked until [`Self::ack`]/[`Self::nack`].
    /// Poison (validator or decode failure) messages are acked and
    /// dropped instead of redelivered forever — head-of-line poison
    /// loops are worse than counted loss — and counted in
    /// [`Self::poisoned_count`].
    ///
    /// # Errors
    ///
    /// Returns the port error when the pull itself fails.
    ///
    /// # Panics
    ///
    /// Codec and validator closures must not panic; panics
    /// propagate (the pulled batch stays in flight until its
    /// visibility timeout).
    pub async fn pull(&self, max: usize, wait_ms: u64) -> Result<Vec<TypedMessage<T>>, DomainError> {
        let raw = self.port.pull(&self.topic, max, wait_ms).await?;
        let mut decoded = Vec::with_capacity(raw.len());
        for message in raw {
            let valid = match &self.validator {
                Some(validator) => validator(&message.payload).is_ok(),
                None => true,
            };
            let value = if valid { self.codec.decode(&message.payload).ok() } else { None };
            if let Some(value) = value {
                decoded.push(TypedMessage { id: message.id, topic: message.topic, value });
            } else if self.port.ack(&self.topic, &message.id).await.is_ok() {
                self.poisoned.fetch_add(1, Ordering::Relaxed);
            }
        }
        Ok(decoded)
    }

    /// Acks a pulled message (never delivered again).
    ///
    /// # Errors
    ///
    /// Returns the port error when the ack fails.
    pub async fn ack(&self, message: &TypedMessage<T>) -> Result<(), DomainError> {
        self.port.ack(&self.topic, &message.id).await
    }

    /// Nacks a pulled message (available for redelivery).
    ///
    /// # Errors
    ///
    /// Returns the port error when the nack fails.
    pub async fn nack(&self, message: &TypedMessage<T>) -> Result<(), DomainError> {
        self.port.nack(&self.topic, &message.id).await
    }
}

impl<T> std::fmt::Debug for TypedConsumer<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TypedConsumer")
            .field("topic", &self.topic)
            .field("poisoned", &self.poisoned.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

/// Sequential push worker over a [`TypedConsumer`].
pub struct TypedPushWorker<T> {
    consumer: TypedConsumer<T>,
    batch: usize,
}

impl<T> TypedPushWorker<T> {
    /// Creates a worker pulling batches of `batch` (at least 1).
    #[must_use]
    pub fn new(consumer: TypedConsumer<T>, batch: usize) -> Self {
        Self { consumer, batch: batch.max(1) }
    }

    /// Runs at most `max_polls` pull cycles, invoking `handler` per
    /// message: `Ok` acks, `Err` nacks. Stops early when the token
    /// is cancelled (checked per poll, not per message). Returns
    /// the number of completed messages.
    ///
    /// The handler is synchronous by design. Like the internal bus,
    /// handler panics are isolated: a panicking message is nacked
    /// and the batch continues. Async consumers compose at the
    /// port layer.
    ///
    /// # Errors
    ///
    /// Returns the port error when a pull, ack, or nack fails; the
    /// remaining batch stays in flight until visibility expiry.
    pub async fn run_polls<F>(
        &self,
        token: &CancellationToken,
        max_polls: usize,
        handler: &F,
    ) -> Result<usize, DomainError>
    where
        F: Fn(&TypedMessage<T>) -> Result<(), DomainError> + Send + Sync,
    {
        let mut completed = 0_usize;
        for _ in 0..max_polls {
            if token.is_cancelled() {
                break;
            }
            let messages = self.consumer.pull(self.batch, 10).await?;
            if messages.is_empty() {
                continue;
            }
            for message in &messages {
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handler(message)
                }));
                match outcome {
                    Ok(Ok(())) => {
                        self.consumer.ack(message).await?;
                    }
                    Ok(Err(_)) | Err(_) => {
                        self.consumer.nack(message).await?;
                    }
                }
                completed += 1;
            }
        }
        Ok(completed)
    }
}

impl<T> std::fmt::Debug for TypedPushWorker<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TypedPushWorker").field("batch", &self.batch).finish_non_exhaustive()
    }
}

/// Request-reply over the port with correlation prefixes and a
/// bounded timeout.
///
/// Requests carry an 8-byte little-endian correlation prefix;
/// replies are published to `{topic}.reply.{corr}` with the same
/// prefix, so concurrent requesters on one instance never cross
/// replies. Correlation ids come from a per-instance counter
/// starting at 1: exactly one requester instance may use a given
/// (port, topic) base — in-process or across processes — because a
/// second client on the same base reuses correlation ids and
/// replies may cross. `serve_once` on any same-base instance
/// serving requests is by design.
pub struct TypedRequestReply<T, R> {
    port: Arc<dyn PubSubPort>,
    topic: String,
    request_codec: Arc<dyn EventCodec<T>>,
    reply_codec: Arc<dyn EventCodec<R>>,
    counter: AtomicU64,
}

impl<T, R> TypedRequestReply<T, R> {
    /// Creates a request-reply pair for `topic`.
    #[must_use]
    pub fn new(
        port: Arc<dyn PubSubPort>,
        topic: impl Into<String>,
        request_codec: Arc<dyn EventCodec<T>>,
        reply_codec: Arc<dyn EventCodec<R>>,
    ) -> Self {
        Self {
            port,
            topic: topic.into(),
            request_codec,
            reply_codec,
            counter: AtomicU64::new(0),
        }
    }

    /// Sends one request and waits up to `timeout_ms` for its reply.
    ///
    /// # Errors
    ///
    /// Returns `PUBSUB_REPLY_TIMEOUT` (Unavailable) when no matching
    /// reply arrives in bounds, `PUBSUB_REPLY_MALFORMED` for a
    /// short/mismatched reply envelope, the reply decode error, or
    /// the encode/port error.
    pub async fn request(&self, value: &T, timeout_ms: u64) -> Result<R, DomainError> {
        let corr = self.counter.fetch_add(1, Ordering::Relaxed).saturating_add(1);
        let mut payload = corr.to_le_bytes().to_vec();
        payload.extend_from_slice(&self.request_codec.encode(value)?);
        self.port.publish(&self.topic, &payload).await?;
        let reply_topic = format!("{}.reply.{corr}", self.topic);
        let deadline = Instant::now()
            .checked_add(Duration::from_millis(timeout_ms))
            .unwrap_or_else(Instant::now);
        loop {
            let messages = self.port.pull(&reply_topic, 1, 25).await?;
            if let Some(message) = messages.into_iter().next() {
                let id = message.id.clone();
                if message.payload.len() < 8 {
                    let _ = self.port.ack(&reply_topic, &id).await;
                    return Err(invalid("PUBSUB_REPLY_MALFORMED", "reply envelope too short"));
                }
                let echoed = u64::from_le_bytes(
                    message.payload[..8].try_into().map_err(|_infallible| {
                        invalid("PUBSUB_REPLY_MALFORMED", "reply envelope too short")
                    })?,
                );
                if echoed != corr {
                    let _ = self.port.ack(&reply_topic, &id).await;
                    return Err(invalid("PUBSUB_REPLY_MALFORMED", "reply correlation mismatch"));
                }
                let decoded = self.reply_codec.decode(&message.payload[8..]);
                let _ = self.port.ack(&reply_topic, &id).await;
                return decoded;
            }
            if Instant::now() >= deadline {
                return Err(DomainError::new(
                    ErrorKind::Unavailable,
                    "PUBSUB_REPLY_TIMEOUT",
                    "no reply arrived within the timeout",
                ));
            }
            // Yield cooperatively once: an immediately-ready empty
            // pull must not starve a single-threaded executor. The
            // pending-then-ready shape re-enters this loop on the
            // next poll instead of parking forever.
            let mut yielded = false;
            std::future::poll_fn(|cx| {
                if yielded {
                    std::task::Poll::Ready(())
                } else {
                    yielded = true;
                    cx.waker().wake_by_ref();
                    std::task::Poll::Pending
                }
            })
            .await;
        }
    }

    /// Serves at most one request: pulls one message, runs
    /// `handler`, publishes the reply, acks the request.
    ///
    /// Returns `Ok(false)` when no request was waiting (or a
    /// poisoned envelope was dropped). A handler error nacks the
    /// request for redelivery and propagates.
    ///
    /// # Errors
    ///
    /// Returns the handler error, or the port/codec error.
    ///
    /// # Panics
    ///
    /// The handler must not panic; a panic propagates (unlike
    /// `run_polls`, single-shot serving does not isolate it) and
    /// the request stays in flight until visibility expiry.
    /// Handlers must be idempotent: side effects repeat if the
    /// request is redelivered after a reply-then-crash.
    pub async fn serve_once<F>(&self, handler: &F) -> Result<bool, DomainError>
    where
        F: Fn(&T) -> Result<R, DomainError> + Send + Sync,
    {
        let messages = self.port.pull(&self.topic, 1, 0).await?;
        let Some(message) = messages.into_iter().next() else {
            return Ok(false);
        };
        if message.payload.len() < 8 {
            let _ = self.port.ack(&self.topic, &message.id).await;
            return Ok(false);
        }
        let corr = u64::from_le_bytes(
            message.payload[..8].try_into().map_err(|_infallible| {
                invalid("PUBSUB_REQUEST_MALFORMED", "request envelope too short")
            })?,
        );
        let Ok(request) = self.request_codec.decode(&message.payload[8..]) else {
            let _ = self.port.ack(&self.topic, &message.id).await;
            return Ok(false);
        };
        match handler(&request) {
            Ok(reply) => {
                let mut payload = corr.to_le_bytes().to_vec();
                payload.extend_from_slice(&self.reply_codec.encode(&reply)?);
                let reply_topic = format!("{}.reply.{corr}", self.topic);
                self.port.publish(&reply_topic, &payload).await?;
                self.port.ack(&self.topic, &message.id).await?;
                Ok(true)
            }
            Err(error) => {
                let _ = self.port.nack(&self.topic, &message.id).await;
                Err(error)
            }
        }
    }
}

impl<T, R> std::fmt::Debug for TypedRequestReply<T, R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TypedRequestReply").field("topic", &self.topic).finish_non_exhaustive()
    }
}
