//! Email and distributed-queue ports (submodule of `ports`).

use alloc::string::String;
use alloc::vec::Vec;

use super::BoxFuture;
use crate::error::DomainError;

/// One outbound email message handed to an [`EmailPort`].
#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmailMessage {
    /// Recipient address (single mailbox, as written by the consumer).
    pub to: String,
    /// Message subject line.
    pub subject: String,
    /// Plain-text body.
    pub body: String,
}

/// Outbound email port; transports (SMTP, provider APIs) are consumer wiring.
#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
pub trait EmailPort: Send + Sync {
    /// Delivers one message.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when the transport cannot accept it.
    fn send(&self, message: EmailMessage) -> BoxFuture<'_, Result<(), DomainError>>;
}

/// One message leased from a [`DistributedQueuePort`].
#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueMessage {
    /// Broker-assigned unique message identifier.
    pub id: String,
    /// Topic the message was enqueued on.
    pub topic: String,
    /// Raw payload bytes.
    pub payload: Vec<u8>,
    /// Number of times the message has been reserved for delivery.
    pub attempts: u32,
}

/// Distributed queue port with visibility-timeout lease semantics.
///
/// Enqueue assigns ids; `reserve` leases the oldest visible message
/// until `now_ms + visibility_ms`; `ack` deletes; `nack` makes the
/// message immediately reservable. Networked drivers (consumer
/// wiring) implement the same contract behind this port.
#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
pub trait DistributedQueuePort: Send + Sync {
    /// Enqueues `payload` on `topic` and returns its message id.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when the broker cannot accept it.
    fn enqueue<'a>(
        &'a self,
        topic: &'a str,
        payload: &'a [u8],
    ) -> BoxFuture<'a, Result<String, DomainError>>;

    /// Leases the oldest visible message on `topic`, if any.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when the broker cannot be queried.
    fn reserve<'a>(
        &'a self,
        topic: &'a str,
        now_ms: u64,
        visibility_ms: u64,
    ) -> BoxFuture<'a, Result<Option<QueueMessage>, DomainError>>;

    /// Deletes the leased message `message_id` after processing.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`NotFound`) for unknown ids.
    fn ack<'a>(&'a self, message_id: &'a str) -> BoxFuture<'a, Result<(), DomainError>>;

    /// Releases the lease on `message_id`, reservable from `now_ms`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`NotFound`) for unknown ids.
    fn nack<'a>(
        &'a self,
        message_id: &'a str,
        now_ms: u64,
    ) -> BoxFuture<'a, Result<(), DomainError>>;
}

