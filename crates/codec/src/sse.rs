//! `#![no_std]` incremental Server-Sent Events (SSE) frame decoder.

use alloc::string::String;
use alloc::vec::Vec;

use crate::error::CodecError;

/// Decoded Server-Sent Event frame.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SseEvent {
 /// Optional event `id`.
    pub id: Option<String>,
 /// Optional `event` type name.
    pub event: Option<String>,
 /// Joined `data:` payload lines.
    pub data: String,
 /// Optional `retry:` interval in milliseconds.
    pub retry_ms: Option<u64>,
}

/// Incremental `#![no_std]` SSE frame decoder handling split CRLF and bounded buffers.
#[derive(Debug, Clone)]
pub struct SseFrameDecoder {
    buf: Vec<u8>,
    max_event_bytes: usize,
    current_id: Option<String>,
    current_event: Option<String>,
    current_data: Vec<String>,
    current_retry: Option<u64>,
    last_event_id: Option<String>,
}

impl SseFrameDecoder {
 /// Creates an [`SseFrameDecoder`] with a strict per-event byte cap.
    pub const fn new(max_event_bytes: usize) -> Self {
        Self {
            buf: Vec::new(),
            max_event_bytes,
            current_id: None,
            current_event: None,
            current_data: Vec::new(),
            current_retry: None,
            last_event_id: None,
        }
    }

 /// Returns the most recent non-empty `id` seen across dispatched events.
    #[must_use]
    pub fn last_event_id(&self) -> Option<&str> {
        self.last_event_id.as_deref().filter(|id| !id.is_empty())
    }

 /// Feeds raw SSE stream bytes and emits any completed events.
 ///
 /// # Errors
 ///
 /// Returns [`CodecError::InvalidSseFrame`] if buffer limits are exceeded or UTF-8 is invalid.
    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<SseEvent>, CodecError> {
        if self.buf.len().saturating_add(chunk.len()) > self.max_event_bytes {
            self.buf.clear();
            return Err(CodecError::InvalidSseFrame);
        }
        self.buf.extend_from_slice(chunk);

        let mut events = Vec::new();
        while let Some(line_end) = self.buf.iter().position(|&b| b == b'\n') {
            let raw_line: Vec<u8> = self.buf.drain(..=line_end).collect();
            let stripped = raw_line
                .strip_suffix(b"\n")
                .unwrap_or(&raw_line)
                .strip_suffix(b"\r")
                .unwrap_or(&raw_line[..raw_line.len().saturating_sub(1)]);
            let line = core::str::from_utf8(stripped).map_err(|_utf| CodecError::InvalidSseFrame)?;

            if line.is_empty() {
                if let Some(ev) = self.dispatch_event() {
                    events.push(ev);
                }
                continue;
            }
            if line.starts_with(':') {
                continue;
            }
            let (field, value) = match line.split_once(':') {
                Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
                None => (line, ""),
            };
            match field {
                "event" if !value.contains('\0') => {
                    self.current_event = Some(String::from(value));
                }
                "data" if !value.contains('\0') => self.current_data.push(String::from(value)),
                "id" => {
                    if !value.contains('\0') {
                        if value.is_empty() {
                            self.current_id = None;
                            self.last_event_id = None;
                        } else {
                            self.current_id = Some(String::from(value));
                        }
                    }
                }
                "retry" if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) => {
                    self.current_retry = value.parse::<u64>().ok();
                }
                _ => {}
            }
        }
        Ok(events)
    }

    fn dispatch_event(&mut self) -> Option<SseEvent> {
        let has_fields = self.current_id.is_some()
            || self.current_event.is_some()
            || !self.current_data.is_empty()
            || self.current_retry.is_some();
        if !has_fields {
            return None;
        }
        let id = self.current_id.take();
        if let Some(ref new_id) = id {
            self.last_event_id = Some(new_id.clone());
        }
        let event = self.current_event.take();
        let data = core::mem::take(&mut self.current_data).join("\n");
        let retry_ms = self.current_retry.take();
        Some(SseEvent {
            id,
            event,
            data,
            retry_ms,
        })
    }
}

/// Fuzz-target entry helper for `fuzz_sse_decoder`.
pub fn fuzz_parse_sse(data: &[u8]) {
    let mut dec = SseFrameDecoder::new(65_536);
    for chunk in data.chunks(7) {
        let _ = dec.push(chunk);
    }
}

#[cfg(test)]
mod tests {
    use super::SseFrameDecoder;

    #[test]
    fn empty_id_line_resets_last_event_id_instead_of_emitting_empty_header() {
        let mut dec = SseFrameDecoder::new(4096);
        let first = dec.push(b"id: 42\ndata: hello\n\n").expect("first");
        assert_eq!(first.len(), 1);
        assert_eq!(dec.last_event_id(), Some("42"));

        let second = dec.push(b"id:\ndata: reset\n\n").expect("second");
        assert_eq!(second.len(), 1);
        assert_eq!(second[0].id, None);
        assert_eq!(dec.last_event_id(), None);
    }
}
