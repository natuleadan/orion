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

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
#[cfg(feature = "events")]
use std::sync::Mutex;

use orion_contracts::{CancellationToken, DomainError, ErrorKind, PubSubPort};

/// Symmetric dispatch and processing observability hook for [`TypedProducer`], [`TypedConsumer`],
/// and [`TypedPushWorker`]. All methods default to no-ops.
pub trait TypedBusHook: Send + Sync {
    /// Called immediately before publishing; may inject trace/correlation metadata into `headers`.
    fn on_before_publish(&self, _topic: &str, _headers: &mut BTreeMap<String, String>) {}
    /// Called after publishing completes with the outcome.
    fn on_after_publish(
        &self,
        _topic: &str,
        _headers: &BTreeMap<String, String>,
        _outcome: Result<(), &DomainError>,
    ) {
    }
    /// Called immediately before a worker processes a pulled message.
    fn on_before_process(
        &self,
        _topic: &str,
        _message_id: &str,
        _headers: &BTreeMap<String, String>,
    ) {
    }
    /// Called after a worker finishes processing a pulled message.
    fn on_after_process(
        &self,
        _topic: &str,
        _message_id: &str,
        _headers: &BTreeMap<String, String>,
        _outcome: Result<(), &DomainError>,
    ) {
    }
}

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
    hook: Option<Arc<dyn TypedBusHook>>,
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
            hook: None,
            #[cfg(feature = "events")]
            dlq: None,
        }
    }

    /// Installs an opt-in [`TypedBusHook`] around publish operations.
    #[must_use]
    pub fn with_hook(mut self, hook: Arc<dyn TypedBusHook>) -> Self {
        self.hook = Some(hook);
        self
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
        self.publish_with_headers(value, &BTreeMap::new()).await
    }

    /// Serializes and publishes `value` with metadata `headers` (invoking any configured [`TypedBusHook`]).
    ///
    /// # Errors
    ///
    /// Returns codec, validator, or port errors (recording in DLQ when configured).
    pub async fn publish_with_headers(
        &self,
        value: &T,
        headers: &BTreeMap<String, String>,
    ) -> Result<(), DomainError> {
        let mut effective_headers = headers.clone();
        if let Some(hook) = &self.hook {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                hook.on_before_publish(&self.topic, &mut effective_headers);
            }));
        }
        let encoded = self.codec.encode(value).and_then(|bytes| {
            if let Some(validator) = &self.validator {
                validator(&bytes)?;
            }
            Ok(bytes)
        });
        let payload = match encoded {
            Ok(p) => p,
            Err(err) => {
                if let Some(hook) = &self.hook {
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        hook.on_after_publish(&self.topic, &effective_headers, Err(&err));
                    }));
                }
                return Err(err);
            }
        };
        let outcome = if effective_headers.is_empty() {
            self.port.publish(&self.topic, &payload).await
        } else {
            self.port
                .publish_with_headers(&self.topic, &payload, &effective_headers)
                .await
        };
        if let Some(hook) = &self.hook {
            let hook_outcome = match &outcome {
                Ok(()) => Ok(()),
                Err(err) => Err(err),
            };
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                hook.on_after_publish(&self.topic, &effective_headers, hook_outcome);
            }));
        }
        match outcome {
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

/// One decoded message with its ack handle and propagated metadata headers.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TypedMessage<T> {
    /// Connection message id (ack/nack handle).
    pub id: String,
    /// Origin topic.
    pub topic: String,
    /// Decoded value.
    pub value: T,
    /// Propagated transport metadata headers.
    pub headers: BTreeMap<String, String>,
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
                decoded.push(TypedMessage {
                    id: message.id,
                    topic: message.topic,
                    value,
                    headers: message.headers,
                });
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
    hook: Option<Arc<dyn TypedBusHook>>,
}

impl<T> TypedPushWorker<T> {
    /// Creates a worker pulling batches of `batch` (at least 1).
    #[must_use]
    pub fn new(consumer: TypedConsumer<T>, batch: usize) -> Self {
        Self { consumer, batch: batch.max(1), hook: None }
    }

    /// Installs an opt-in [`TypedBusHook`] around message processing.
    #[must_use]
    pub fn with_hook(mut self, hook: Arc<dyn TypedBusHook>) -> Self {
        self.hook = Some(hook);
        self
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
                if let Some(hook) = &self.hook {
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        hook.on_before_process(&message.topic, &message.id, &message.headers);
                    }));
                }
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handler(message)
                }));
                let hook_err = DomainError::new(
                    ErrorKind::Internal,
                    "TYPED_BUS_HANDLER_PANIC",
                    "typed bus handler panicked",
                );
                let hook_result: Result<(), &DomainError> = match &outcome {
                    Ok(Ok(())) => Ok(()),
                    Ok(Err(e)) => Err(e),
                    Err(_) => Err(&hook_err),
                };
                if let Some(hook) = &self.hook {
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        hook.on_after_process(
                            &message.topic,
                            &message.id,
                            &message.headers,
                            hook_result,
                        );
                    }));
                }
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

pub use crate::typed_req_reply::TypedRequestReply;

#[cfg(test)]
#[path = "typed_bus_tests.rs"]
mod tests;
