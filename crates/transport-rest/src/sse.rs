//! Server-Sent Events emitter and `POST-SSE` request extractor.

use std::collections::VecDeque;
use std::fmt::Write as _;

use orion_contracts::{CancellationToken, DomainError};

use crate::error::RestError;

#[path = "sse_replay.rs"]
pub mod replay;

pub use replay::{
    LastEventId, ReplayChannel, ReplayConnectionState, ReplayError, ReplayWindow, SseReplayGuard,
};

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

    /// Validates and sets an event identifier, rejecting empty strings and `\r`/`\n`/`\0`.
    ///
    /// # Errors
    ///
    /// Returns [`RestError::BadRequest`] if `id` is empty or contains CR, LF, or NUL.
    pub fn try_with_id(mut self, id: impl Into<String>) -> Result<Self, RestError> {
        let candidate = id.into();
        if candidate.is_empty() || candidate.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0')) {
            return Err(RestError::BadRequest("invalid sse event id"));
        }
        self.id = Some(candidate);
        Ok(self)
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
            out.push_str(&sanitize_field(id));
            out.push('\n');
        }
        if let Some(event) = &self.event {
            out.push_str("event: ");
            out.push_str(&sanitize_field(event));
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

/// Builds an uncompressed `text/event-stream` response.
#[must_use]
pub fn sse_response(body: Vec<u8>) -> crate::pipeline::HttpResponse {
    use crate::pipeline::HttpResponse;

    let mut response = HttpResponse::new(200);
    response.push_header("content-type", "text/event-stream");
    response.push_header("cache-control", "no-store");
    response.push_header("x-accel-buffering", "no");
    response.body = body;
    response
}

/// Comment frame used as a keep-alive while a stream is idle.
pub const SSE_PING: &str = ": ping\n\n";

/// Reports whether an idle SSE stream should emit its keep-alive frame.
#[must_use]
pub const fn is_ping_due(elapsed_ms: u64) -> bool {
    elapsed_ms >= 23_000
}

fn sanitize_field(value: &str) -> String {
    value
        .chars()
        .filter(|character| !matches!(character, '\r' | '\n' | '\0'))
        .collect()
}

/// Cancellable SSE frame sequence with idle keep-alive.
#[derive(Debug)]
pub struct EventFanout {
    frames: VecDeque<String>,
    cancellation: CancellationToken,
    last_emit_ms: u64,
}

impl EventFanout {
    /// Creates a stream from canonical events.
    #[must_use]
    pub fn new(events: Vec<SseEvent>, cancellation: CancellationToken) -> Self {
        Self {
            frames: events.into_iter().map(|event| event.encode()).collect(),
            cancellation,
            last_emit_ms: 0,
        }
    }

    /// Returns the next frame, honoring cancellation and the 23s keep-alive.
    #[must_use]
    pub fn next_frame(&mut self, now_ms: u64) -> Option<String> {
        if self.cancellation.is_cancelled() {
            return None;
        }
        if is_ping_due(now_ms.saturating_sub(self.last_emit_ms)) {
            self.last_emit_ms = now_ms;
            return Some(String::from(SSE_PING));
        }
        let frame = self.frames.pop_front()?;
        self.last_emit_ms = now_ms;
        Some(frame)
    }
}

/// Cancellable framed `POST-SSE` response.
#[derive(Debug)]
pub struct PostSseStream {
    frames: VecDeque<String>,
    cancellation: CancellationToken,
}

impl PostSseStream {
    /// Creates a response stream from an authorized `POST-SSE` body.
    #[must_use]
    pub fn new(body: PostSseBody, cancellation: CancellationToken) -> Self {
        let mut frames = VecDeque::new();
        frames.push_back(
            SseEvent::data(body.json)
                .with_id(body.last_event_id.unwrap_or_else(|| String::from("0")))
                .encode(),
        );
        Self { frames, cancellation }
    }

    /// Returns the next frame unless cancelled.
    #[must_use]
    pub fn next_frame(&mut self) -> Option<String> {
        if self.cancellation.is_cancelled() {
            return None;
        }
        self.frames.pop_front()
    }
}

/// Authorizes a `POST-SSE` body before exposing its JSON document.
///
/// # Errors
///
/// Returns [`RestError::Domain`] when `authorize` rejects the request.
pub fn parse_post_sse_authorized(
    body: &[u8],
    content_type: &str,
    last_event_id: Option<&str>,
    max_bytes: usize,
    authorize: impl FnOnce() -> Result<(), DomainError>,
) -> Result<PostSseBody, RestError> {
    authorize().map_err(RestError::Domain)?;
    parse_post_sse(body, content_type, last_event_id, max_bytes)
}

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

/// Extracts a `POST-SSE` body only after its replay cursor passes the guard.
///
/// # Errors
///
/// Returns [`RestError`] when the cursor is malformed, belongs to another
/// tenant, or falls outside the retained window, or when the body extractor
/// rejects the media type or size.
pub fn parse_post_sse_with_replay(
    body: &[u8],
    content_type: &str,
    last_event_id: Option<&str>,
    max_bytes: usize,
    guard: &SseReplayGuard,
) -> Result<PostSseBody, RestError> {
    guard.validate(last_event_id)?;
    parse_post_sse(body, content_type, last_event_id, max_bytes)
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
