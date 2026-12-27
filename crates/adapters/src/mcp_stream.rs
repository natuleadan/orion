//! Streamable MCP transport: notification queue and GET stream.

use std::collections::{BTreeMap, VecDeque};

use orion_codec::json::{parse_json_with_limits, to_json_string};
use orion_contracts::{DomainError, ErrorKind};

use super::McpAdapter;
use orion_mux::mux::HttpAdapterResponse;

impl McpAdapter {
    /// Returns whether `session_id` names a live issued session.
    #[must_use]
    pub fn has_valid_session(&self, session_id: &str) -> bool {
        self.sessions.validate(session_id)
    }

    /// Sets how many server notifications the stream queue retains (minimum 1).
    #[must_use]
    pub fn with_notification_capacity(mut self, capacity: usize) -> Self {
        self.notification_capacity = capacity.max(1);
        self
    }

    /// Queues one server notification for `session_id`'s GET stream (the
    /// empty session id is the stateless bucket); when that bucket is full
    /// its oldest entry is dropped. The message is re-serialized compactly,
    /// so stored notifications never contain raw line breaks.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`MCP_NOTIFICATION_INVALID`) when the message
    /// is not a single JSON value under this adapter limits.
    pub fn queue_notification(&self, session_id: &str, message_json: impl Into<String>) -> Result<usize, DomainError> {
        let invalid = || {
            DomainError::new(
                ErrorKind::InvalidInput,
                "MCP_NOTIFICATION_INVALID",
                "server notification is not valid JSON",
            )
        };
        let parsed = parse_json_with_limits(&message_json.into(), self.limits).map_err(|_err| invalid())?;
        let message = to_json_string(&parsed).map_err(|_err| invalid())?;
        self.sessions.prune_buckets(&self.notifications);
        let mut guard = self.notifications.lock().map_err(|_poison| {
            DomainError::new(ErrorKind::Internal, "MCP_NOTIFICATION_LOCKED", "notification queue is unavailable")
        })?;
        let bucket = guard.entry(String::from(session_id)).or_default();
        while bucket.len() >= self.notification_capacity {
            bucket.pop_front();
        }
        bucket.push_back(message);
        Ok(bucket.len())
    }

    /// Returns how many notifications are queued for `session_id`.
    #[must_use]
    pub fn pending_notifications(&self, session_id: &str) -> usize {
        self.sessions.prune_buckets(&self.notifications);
        self.notifications
            .lock()
            .map_or(0, |guard| guard.get(session_id).map_or(0, VecDeque::len))
    }

    /// Drains the queued notifications of `session_id` in publication order.
    #[must_use]
    pub fn drain_notifications_for(&self, session_id: &str) -> Vec<String> {
        self.sessions.prune_buckets(&self.notifications);
        self.notifications.lock().map_or_else(
            |_poison| Vec::new(),
            |mut guard| guard.remove(session_id).map_or_else(Vec::new, |bucket| bucket.into_iter().collect()),
        )
    }

    pub(super) fn handle_stream_get(
        &self,
        headers: &BTreeMap<String, String>,
    ) -> Result<HttpAdapterResponse, DomainError> {
        let supplied_session = headers.get("mcp-session-id").map(String::as_str);
        self.guard.validate_request(
            headers.get("host").map(String::as_str),
            headers.get("origin").map(String::as_str),
            self.session.as_deref(),
            supplied_session,
            0,
        )?;
        if self.session.is_none()
            && let Some(sid) = supplied_session
            && !self.sessions.validate(sid)
        {
            self.sessions.prune_buckets(&self.notifications);
            return Err(DomainError::new(
                ErrorKind::Forbidden,
                "MCP_SESSION_INVALID",
                "invalid or expired mcp session",
            ));
        }
        if self.session.is_none() && self.require_session && supplied_session.is_none() {
            return Err(DomainError::new(
                ErrorKind::Forbidden,
                "MCP_SESSION_MISSING",
                "mcp-session-id header required",
            ));
        }
        let mut body = String::new();
        for notification in self.drain_notifications_for(supplied_session.unwrap_or("")) {
            body.push_str("event: message\ndata: ");
            body.push_str(&notification);
            body.push_str("\n\n");
        }
        let mut response_headers = BTreeMap::new();
        response_headers.insert(String::from("content-type"), String::from("text/event-stream"));
        response_headers.insert(String::from("cache-control"), String::from("no-cache"));
        Ok(HttpAdapterResponse { status: 200, body: body.into_bytes(), headers: response_headers })
    }
}
