//! Correlated request-reply over [`PubSubPort`] with optional sanitized RPC error propagation.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use orion_contracts::{DomainError, ErrorKind, PubSubPort, RpcErrorClass};

use crate::typed_bus::{EventCodec, invalid};

const TAG_OK: u8 = 0x00;
const TAG_ERR: u8 = 0x01;

/// Request-reply over the port with correlation prefixes and a bounded timeout.
///
/// Requests carry an 8-byte little-endian correlation prefix; replies are published
/// to `{topic}.reply.{corr}` with the same prefix so concurrent requesters on one
/// instance never cross replies.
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
    /// Returns `PUBSUB_REPLY_TIMEOUT` (Unavailable) when no matching reply arrives in bounds,
    /// `PUBSUB_REPLY_MALFORMED` for a short/mismatched reply envelope, or codec/port errors.
    pub async fn request(&self, value: &T, timeout_ms: u64) -> Result<R, DomainError> {
        let body = self.request_raw(value, timeout_ms).await?;
        self.reply_codec.decode(&body)
    }

    /// Sends one request expecting a tagged reply (`0x00` payload or `0x01` sanitized RPC error).
    ///
    /// # Errors
    ///
    /// Propagates the sanitized remote [`DomainError`], timeout, malformed envelope, or codec error.
    pub async fn request_tagged(&self, value: &T, timeout_ms: u64) -> Result<R, DomainError> {
        let body = self.request_raw(value, timeout_ms).await?;
        let Some((&tag, rest)) = body.split_first() else {
            return Err(invalid("PUBSUB_REPLY_MALFORMED", "empty tagged reply envelope"));
        };
        match tag {
            TAG_OK => self.reply_codec.decode(rest),
            TAG_ERR => Err(decode_sanitized_error(rest)),
            _ => Err(invalid("PUBSUB_REPLY_MALFORMED", "unknown tagged reply discriminator")),
        }
    }

    async fn request_raw(&self, value: &T, timeout_ms: u64) -> Result<Vec<u8>, DomainError> {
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
                let body = message.payload[8..].to_vec();
                let _ = self.port.ack(&reply_topic, &id).await;
                return Ok(body);
            }
            if Instant::now() >= deadline {
                return Err(DomainError::new(
                    ErrorKind::Unavailable,
                    "PUBSUB_REPLY_TIMEOUT",
                    "no reply arrived within the timeout",
                ));
            }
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

    /// Serves at most one request: pulls one message, runs `handler`, publishes the reply, acks.
    ///
    /// # Errors
    ///
    /// Returns the handler error (after nacking), or port/codec errors.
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

    /// Serves at most one request using tagged replies so sanitized domain/internal errors
    /// propagate back to [`Self::request_tagged`] without leaking internal messages.
    ///
    /// # Errors
    ///
    /// Returns port or codec errors.
    pub async fn serve_once_sanitized<F>(&self, handler: &F) -> Result<bool, DomainError>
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
        let mut payload = corr.to_le_bytes().to_vec();
        match handler(&request) {
            Ok(reply) => {
                payload.push(TAG_OK);
                payload.extend_from_slice(&self.reply_codec.encode(&reply)?);
            }
            Err(error) => {
                payload.push(TAG_ERR);
                encode_sanitized_error(&error, &mut payload);
            }
        }
        let reply_topic = format!("{}.reply.{corr}", self.topic);
        self.port.publish(&reply_topic, &payload).await?;
        self.port.ack(&self.topic, &message.id).await?;
        Ok(true)
    }
}

fn encode_sanitized_error(err: &DomainError, out: &mut Vec<u8>) {
    let (class, code, msg) = err.rpc_sanitized();
    let class_byte: u8 = match class {
        RpcErrorClass::Domain => 1,
        _ => 0,
    };
    out.push(class_byte);
    let code_bytes = code.as_bytes();
    let code_len = u16::try_from(code_bytes.len()).unwrap_or(u16::MAX);
    out.extend_from_slice(&code_len.to_le_bytes());
    out.extend_from_slice(&code_bytes[..usize::from(code_len)]);
    out.extend_from_slice(msg.as_bytes());
}

fn decode_sanitized_error(bytes: &[u8]) -> DomainError {
    if bytes.len() < 3 {
        return DomainError::new(ErrorKind::Internal, "INTERNAL_ERROR", "internal error");
    }
    let class_byte = bytes[0];
    let code_len = usize::from(u16::from_le_bytes([bytes[1], bytes[2]]));
    if bytes.len() < 3 + code_len {
        return DomainError::new(ErrorKind::Internal, "INTERNAL_ERROR", "internal error");
    }
    if class_byte != 1 {
        return DomainError::new(ErrorKind::Internal, "INTERNAL_ERROR", "internal error");
    }
    let msg = String::from_utf8_lossy(&bytes[3 + code_len..]).into_owned();
    DomainError::with_owned_message(ErrorKind::InvalidInput, "RPC_DOMAIN_ERROR", msg)
}

impl<T, R> std::fmt::Debug for TypedRequestReply<T, R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TypedRequestReply")
            .field("topic", &self.topic)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::TypedRequestReply;
    use crate::pubsub_inmemory::InMemoryPubSub;
    use crate::typed_bus::BytesCodec;
    use orion_contracts::{DomainError, ErrorKind};
    use std::sync::Arc;

    #[test]
    fn tagged_request_reply_scrubs_internal_errors_and_preserves_domain_errors() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
        rt.block_on(async {
            let port = Arc::new(InMemoryPubSub::new());
            let rpc = Arc::new(TypedRequestReply::new(
                port,
                "orders.rpc",
                Arc::new(BytesCodec),
                Arc::new(BytesCodec),
            ));

            let srv = Arc::clone(&rpc);
            let h = tokio::spawn(async move {
                loop {
                    if srv
                        .serve_once_sanitized(&|_req: &Vec<u8>| -> Result<Vec<u8>, DomainError> {
                            Err(DomainError::new(
                                ErrorKind::Internal,
                                "DB_LEAK",
                                "secret sql password",
                            ))
                        })
                        .await
                        .expect("serve")
                    {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            });
            let err = rpc.request_tagged(&b"q".to_vec(), 500).await.expect_err("internal err");
            let _ = h.await;
            assert_eq!(err.kind(), ErrorKind::Internal);
            assert_eq!(err.message(), "internal error");
            assert!(!err.message().contains("password"));

            let srv2 = Arc::clone(&rpc);
            let h2 = tokio::spawn(async move {
                loop {
                    if srv2
                        .serve_once_sanitized(&|_req: &Vec<u8>| -> Result<Vec<u8>, DomainError> {
                            Err(DomainError::new(
                                ErrorKind::InvalidInput,
                                "BAD_QTY",
                                "quantity must be positive",
                            ))
                        })
                        .await
                        .expect("serve2")
                    {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            });
            let dom_err = rpc.request_tagged(&b"q2".to_vec(), 500).await.expect_err("domain err");
            let _ = h2.await;
            assert_eq!(dom_err.kind(), ErrorKind::InvalidInput);
            assert_eq!(dom_err.message(), "quantity must be positive");
        });
    }
}
