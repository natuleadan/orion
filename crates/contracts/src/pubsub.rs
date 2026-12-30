//! Pub/sub connection port and its message type.
//!
//! `PubSubPort` historically only published.
//! The typed bus layer also pulls, acks, and nacks through
//! the same consumer-supplied connection; [`BusMessage`] is the
//! transport-neutral unit those operations move. Ack semantics are
//! the deduplication contract: an acked message id is never
//! delivered again by a conforming connection.

#[cfg(target_has_atomic = "ptr")]
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

#[cfg(target_has_atomic = "ptr")]
use crate::error::{DomainError, ErrorKind};
#[cfg(target_has_atomic = "ptr")]
use crate::ports::BoxFuture;

/// One message pulled from a topic.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct BusMessage {
    /// Connection-assigned unique message id (ack/nack handle).
    pub id: String,
    /// Origin topic.
    pub topic: String,
    /// Serialized payload bytes.
    pub payload: Vec<u8>,
    /// Optional transport metadata headers (trace context, correlation, tenant).
    pub headers: BTreeMap<String, String>,
}

impl BusMessage {
    /// Creates a message with an empty header map.
    #[must_use]
    pub fn new(id: String, topic: String, payload: Vec<u8>) -> Self {
        Self {
            id,
            topic,
            payload,
            headers: BTreeMap::new(),
        }
    }

    /// Attaches transport metadata headers to this message.
    #[must_use]
    pub fn with_headers(mut self, headers: BTreeMap<String, String>) -> Self {
        self.headers = headers;
        self
    }
}

/// Publish-subscribe port for distributed events and cache invalidation.
///
/// The concrete connection (a broker client) is consumer-supplied.
/// `pull`/`ack`/`nack` have unsupported-by-default implementations
/// so publish-only connections keep compiling; connections backing
/// the typed bus override them. Delivery is at-least-once until
/// acked: an acked message id must never be delivered again.
#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
pub trait PubSubPort: Send + Sync {
 /// Publishes a payload to `topic`.
 ///
 /// # Errors
 /// Returns [`DomainError`] if the broker rejects the publish.
    fn publish<'a>(
        &'a self,
        topic: &'a str,
        payload: &'a [u8],
    ) -> BoxFuture<'a, Result<(), DomainError>>;

    /// Publishes a payload with metadata `headers` to `topic`.
    ///
    /// Default implementation delegates to [`Self::publish`] so existing
    /// broker connections remain source-compatible.
    ///
    /// # Errors
    /// Returns [`DomainError`] if the broker rejects the publish.
    fn publish_with_headers<'a>(
        &'a self,
        topic: &'a str,
        payload: &'a [u8],
        headers: &'a BTreeMap<String, String>,
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        let _ = headers;
        self.publish(topic, payload)
    }

 /// Pulls up to `max` available messages from `topic`, waiting at
 /// most `wait_ms` for work. Pulled messages stay unacked (and are
 /// redelivered after the connection's visibility timeout) until
 /// [`Self::ack`] or [`Self::nack`].
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] when the connection fails or pulling
 /// is unsupported by this connection.
    fn pull<'a>(
        &'a self,
        topic: &'a str,
        max: usize,
        wait_ms: u64,
    ) -> BoxFuture<'a, Result<Vec<BusMessage>, DomainError>> {
        let _ = (topic, max, wait_ms);
        Box::pin(async {
            Err(DomainError::new(
                ErrorKind::Unavailable,
                "PUBSUB_UNSUPPORTED",
                "pull is not supported by this connection",
            ))
        })
    }

 /// Acks a pulled message: it must never be delivered again.
 /// Acking an unknown or already-acked id is idempotent (`Ok`).
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] when the connection fails.
    fn ack<'a>(&'a self, topic: &'a str, id: &'a str) -> BoxFuture<'a, Result<(), DomainError>> {
        let _ = (topic, id);
        Box::pin(async {
            Err(DomainError::new(
                ErrorKind::Unavailable,
                "PUBSUB_UNSUPPORTED",
                "ack is not supported by this connection",
            ))
        })
    }

 /// Nacks a pulled message: it becomes available for redelivery.
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] when the connection fails or the
 /// message is unknown to this connection.
    fn nack<'a>(&'a self, topic: &'a str, id: &'a str) -> BoxFuture<'a, Result<(), DomainError>> {
        let _ = (topic, id);
        Box::pin(async {
            Err(DomainError::new(
                ErrorKind::Unavailable,
                "PUBSUB_UNSUPPORTED",
                "nack is not supported by this connection",
            ))
        })
    }
}
