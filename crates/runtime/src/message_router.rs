//! Multi-pattern microservice message and event router over [`orion_contracts::PubSubPort`].

use std::sync::Arc;

use orion_contracts::{BusMessage, DomainError, ErrorKind};

use crate::events::matches_topic_pattern;

/// Request-reply message handler returning a serialized reply payload.
pub type MessagePatternHandler =
    Arc<dyn Fn(&BusMessage) -> Result<Vec<u8>, DomainError> + Send + Sync>;

/// Fire-and-forget event handler.
pub type EventPatternHandler = Arc<dyn Fn(&BusMessage) -> Result<(), DomainError> + Send + Sync>;

/// Optional RPC error mapper invoked before a failure is returned to callers.
pub type RpcErrorMapper = Arc<dyn Fn(DomainError) -> DomainError + Send + Sync>;

/// Macro-free multi-pattern router dispatching [`BusMessage`]s by exact or wildcard topic patterns.
#[derive(Default)]
pub struct MessagePatternRouter {
    messages: Vec<(String, MessagePatternHandler)>,
    events: Vec<(String, EventPatternHandler)>,
    error_mapper: Option<RpcErrorMapper>,
}

impl std::fmt::Debug for MessagePatternRouter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MessagePatternRouter")
            .field("message_routes", &self.messages.len())
            .field("event_routes", &self.events.len())
            .finish_non_exhaustive()
    }
}

impl MessagePatternRouter {
    /// Creates an empty [`MessagePatternRouter`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a request-reply handler for exact or wildcard `pattern` (`order.*`, `order.**`).
    #[must_use]
    pub fn on_message<F>(mut self, pattern: impl Into<String>, handler: F) -> Self
    where
        F: Fn(&BusMessage) -> Result<Vec<u8>, DomainError> + Send + Sync + 'static,
    {
        self.messages.push((pattern.into(), Arc::new(handler)));
        self
    }

    /// Registers a fire-and-forget event handler for exact or wildcard `pattern`.
    #[must_use]
    pub fn on_event<F>(mut self, pattern: impl Into<String>, handler: F) -> Self
    where
        F: Fn(&BusMessage) -> Result<(), DomainError> + Send + Sync + 'static,
    {
        self.events.push((pattern.into(), Arc::new(handler)));
        self
    }

    /// Installs an opt-in RPC error mapper (e.g. sanitizing or normalizing domain faults).
    #[must_use]
    pub fn with_error_mapper<F>(mut self, mapper: F) -> Self
    where
        F: Fn(DomainError) -> DomainError + Send + Sync + 'static,
    {
        self.error_mapper = Some(Arc::new(mapper));
        self
    }

    /// Dispatches a request-reply message to the first matching `on_message` route with `catch_unwind`.
    ///
    /// # Errors
    ///
    /// Returns `NotFound` when no pattern matches, `Internal` on handler panic, or the mapped error.
    pub fn dispatch_message(&self, msg: &BusMessage) -> Result<Vec<u8>, DomainError> {
        let Some((_, handler)) = self
            .messages
            .iter()
            .find(|(pat, _)| matches_topic_pattern(pat, &msg.topic))
        else {
            return Err(self.map_err(DomainError::new(
                ErrorKind::NotFound,
                "MESSAGE_PATTERN_NOT_FOUND",
                "no message pattern matched topic",
            )));
        };
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handler(msg)));
        match outcome {
            Ok(Ok(reply)) => Ok(reply),
            Ok(Err(err)) => Err(self.map_err(err)),
            Err(_) => Err(self.map_err(DomainError::new(
                ErrorKind::Internal,
                "MESSAGE_HANDLER_PANIC",
                "message handler panicked",
            ))),
        }
    }

    /// Dispatches an event to every matching `on_event` handler with `catch_unwind` isolation.
    ///
    /// Returns `(invoked_count, failure_count)`.
    #[must_use]
    pub fn dispatch_event(&self, msg: &BusMessage) -> (usize, usize) {
        let mut invoked = 0_usize;
        let mut failed = 0_usize;
        for (pat, handler) in &self.events {
            if !matches_topic_pattern(pat, &msg.topic) {
                continue;
            }
            invoked += 1;
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handler(msg)));
            if !matches!(outcome, Ok(Ok(()))) {
                failed += 1;
            }
        }
        (invoked, failed)
    }

    fn map_err(&self, err: DomainError) -> DomainError {
        match &self.error_mapper {
            Some(mapper) => mapper(err),
            None => err,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::MessagePatternRouter;
    use orion_contracts::{BusMessage, DomainError, ErrorKind};

    fn msg(topic: &str, payload: &[u8]) -> BusMessage {
        BusMessage::new(
            String::from("m-1"),
            String::from(topic),
            payload.to_vec(),
        )
    }

    #[test]
    fn routes_wildcard_messages_and_events_with_error_mapper_and_panic_isolation() {
        let router = MessagePatternRouter::new()
            .on_message("orders.*", |m| Ok(m.payload.clone()))
            .on_message("boom.**", |_m| panic!("handler exploded"))
            .on_event("audit.**", |_m| Ok(()))
            .on_event("audit.fail", |_m| Err(DomainError::new(ErrorKind::InvalidInput, "E", "e")))
            .with_error_mapper(|e| {
                let (_, code, msg_txt) = e.rpc_sanitized();
                DomainError::with_owned_message(e.kind(), code, String::from(msg_txt))
            });

        assert_eq!(router.dispatch_message(&msg("orders.create", b"ok")).expect("ok"), b"ok");
        let panicked = router.dispatch_message(&msg("boom.deep.path", b"")).expect_err("panic caught");
        assert_eq!(panicked.message(), "internal error");

        assert_eq!(router.dispatch_event(&msg("audit.fail", b"")), (2, 1));
    }
}
