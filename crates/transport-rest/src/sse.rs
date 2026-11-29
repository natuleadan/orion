//! Server-Sent Events emitter and `POST-SSE` request extractor.

use std::fmt::Write as _;

use crate::error::RestError;

/// One server-sent event with canonical wire framing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEvent {
 /// Optional event identifier emitted as `id:`.
    pub id: Option<String>,
 /// Optional event type emitted as `event:`.
    pub event: Option<String>,
 /// Payload lines; each line is prefixed with `data:`.
    pub data: Vec<String>,
 /// Optional reconnection delay in milliseconds.
    pub retry_ms: Option<u64>,
}

impl SseEvent {
 /// Creates an event from a single payload string.
    pub fn data(value: impl Into<String>) -> Self {
        Self {
            id: None,
            event: None,
            data: vec![value.into()],
            retry_ms: None,
        }
    }

    /// Adds an event identifier.
    #[must_use]
    pub fn with_id(mut self, id: impl Into<String>) -> Self {
        self.id = Some(id.into());
        self
    }

    /// Adds an event type.
    #[must_use]
    pub fn with_event(mut self, event: impl Into<String>) -> Self {
        self.event = Some(event.into());
        self
    }

    /// Adds a reconnection delay.
    #[must_use]
    pub const fn with_retry(mut self, retry_ms: u64) -> Self {
        self.retry_ms = Some(retry_ms);
        self
    }

    /// Encodes the event as one SSE frame terminated by a blank line.
    #[must_use]
    pub fn encode(&self) -> String {
        let mut out = String::new();
        if let Some(id) = &self.id {
            out.push_str("id: ");
            out.push_str(id);
            out.push('\n');
        }
        if let Some(event) = &self.event {
            out.push_str("event: ");
            out.push_str(event);
            out.push('\n');
        }
        if let Some(retry) = self.retry_ms {
            let _ = writeln!(out, "retry: {retry}");
        }
        for line in self.data.iter().flat_map(|value| value.split('\n')) {
            out.push_str("data: ");
            out.push_str(line);
            out.push('\n');
        }
        out.push('\n');
        out
    }
}

/// Comment frame used as a keep-alive while a stream is idle.
pub const SSE_PING: &str = ": ping\n\n";

/// Parsed `POST-SSE` body carrying a JSON document and a resume cursor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostSseBody {
 /// Raw JSON document extracted from the request body.
    pub json: String,
 /// Resume cursor supplied by `Last-Event-ID`.
    pub last_event_id: Option<String>,
}

/// Extracts a bounded JSON body for a `POST-SSE` request.
///
/// # Errors
///
/// Returns [`RestError::UnsupportedMediaType`] for non-JSON content and
/// [`RestError::PayloadLimitExceeded`] when the body exceeds `max_bytes`.
pub fn parse_post_sse(
    body: &[u8],
    content_type: &str,
    last_event_id: Option<&str>,
    max_bytes: usize,
) -> Result<PostSseBody, RestError> {
    if !content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .eq_ignore_ascii_case("application/json")
    {
        return Err(RestError::UnsupportedMediaType);
    }
    if body.len() > max_bytes {
        return Err(RestError::PayloadLimitExceeded);
    }
    Ok(PostSseBody {
        json: String::from_utf8(body.to_vec()).map_err(|_err| RestError::BadRequest("invalid utf-8"))?,
        last_event_id: last_event_id.map(String::from),
    })
}

/// Deterministic fuzz entry for the `POST-SSE` extractor and emitter.
pub fn fuzz_parse_post_sse(data: &[u8]) {
    if let Ok(parsed) = parse_post_sse(data, "application/json", Some("7"), 4_096) {
        let _ = SseEvent::data(parsed.json).with_id("7").encode();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multiline_payload_uses_one_data_field_per_line() {
        let frame = SseEvent::data("first\nsecond").encode();
        assert_eq!(frame, "data: first\ndata: second\n\n");
    }

    #[test]
    fn full_event_emits_id_event_retry_and_data() {
        let frame = SseEvent::data("payload")
            .with_id("42")
            .with_event("order")
            .with_retry(2_000)
            .encode();
        assert_eq!(
            frame,
            "id: 42\nevent: order\nretry: 2000\ndata: payload\n\n"
        );
    }

    #[test]
    fn colon_only_payload_is_preserved() {
        assert_eq!(SseEvent::data("metadata: ok").encode(), "data: metadata: ok\n\n");
    }

    #[test]
    fn post_sse_extracts_json_and_cursor() {
        let parsed = parse_post_sse(b"{\"x\":1}", "application/json; charset=utf-8", Some("7"), 128)
            .expect("parsed");
        assert_eq!(parsed.json, "{\"x\":1}");
        assert_eq!(parsed.last_event_id.as_deref(), Some("7"));
    }

    #[test]
    fn post_sse_rejects_wrong_content_type() {
        let err = parse_post_sse(b"x", "text/plain", None, 128).expect_err("rejected");
        assert_eq!(err, RestError::UnsupportedMediaType);
    }

    #[test]
    fn post_sse_rejects_oversized_body() {
        let err = parse_post_sse(b"123456", "application/json", None, 4).expect_err("rejected");
        assert_eq!(err, RestError::PayloadLimitExceeded);
    }

    #[test]
    fn ping_frame_is_a_comment() {
        assert_eq!(SSE_PING, ": ping\n\n");
    }
}
