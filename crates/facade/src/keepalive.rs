//! Reusable request buffer for HTTP keep-alive connections.
//!
//! One buffer serves every request on a single connection. Raw bytes and
//! scratch fields keep their allocation across requests, while every
//! per-request view is cleared at the boundary. Exact `:param` captures and
//! retained header values are copied verbatim, so a previous request can
//! never bleed into the next one.

use std::collections::BTreeMap;

/// Largest head and body block one connection may buffer at once.
const MAX_BUFFERED_BYTES: usize = 64 * 1024;

/// Exact values of one parsed keep-alive request.
///
/// The view borrows from [`HttpKeepAliveBuffer`]; no value is normalized,
/// decoded, or trimmed beyond the HTTP field rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeepAliveView<'a> {
    /// Method token exactly as received.
    pub method: &'a str,
    /// Request target exactly as received.
    pub path: &'a str,
    /// Retained headers keyed by lower-cased names with exact values.
    pub headers: &'a BTreeMap<String, String>,
    /// Route captures keyed by parameter name with exact values.
    pub params: &'a BTreeMap<String, String>,
    /// Raw body bytes exactly as received.
    pub body: &'a [u8],
}

/// Reusable scratch buffer for sequential requests on one keep-alive connection.
///
/// Call [`Self::push`] with socket bytes, then [`Self::parse`] with a route
/// pattern. A successful parse consumes exactly one request and leaves any
/// pipelined bytes for the next call.
#[derive(Debug, Default)]
pub struct HttpKeepAliveBuffer {
    raw: Vec<u8>,
    method: String,
    path: String,
    body: Vec<u8>,
    headers: BTreeMap<String, String>,
    params: BTreeMap<String, String>,
}

impl HttpKeepAliveBuffer {
    /// Creates an empty buffer with no retained request values.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            raw: Vec::new(),
            method: String::new(),
            path: String::new(),
            body: Vec::new(),
            headers: BTreeMap::new(),
            params: BTreeMap::new(),
        }
    }

    /// Appends socket bytes, rejecting a block that would exceed the ceiling.
    ///
    /// Returns `false` when the buffer would pass `MAX_BUFFERED_BYTES`; the
    /// caller must close the connection instead of retrying forever.
    pub fn push(&mut self, chunk: &[u8]) -> bool {
        if chunk.len() > MAX_BUFFERED_BYTES.saturating_sub(self.raw.len()) {
            return false;
        }
        self.raw.extend_from_slice(chunk);
        true
    }

    /// Clears every per-request value while keeping all allocations.
    ///
    /// Raw bytes stay in place so pipelined requests remain available to
    /// [`Self::parse`].
    pub fn reset(&mut self) {
        self.method.clear();
        self.path.clear();
        self.body.clear();
        self.headers.clear();
        self.params.clear();
    }

    /// Returns the values of the most recently parsed request.
    #[must_use]
    pub fn view(&self) -> KeepAliveView<'_> {
        KeepAliveView {
            method: &self.method,
            path: &self.path,
            headers: &self.headers,
            params: &self.params,
            body: &self.body,
        }
    }

    /// Returns the retained capacity of the raw read buffer.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.raw.capacity()
    }

    /// Ensures capacity in the reusable raw connection read buffer.
    #[cfg(feature = "resilience")]
    pub(crate) fn reserve_raw_capacity(&mut self, min_cap: usize) {
        if self.raw.capacity() < min_cap {
            self.raw.reserve(min_cap - self.raw.capacity());
        }
    }

    /// Exposes buffered socket bytes retained across keep-alive requests.
    #[cfg(feature = "resilience")]
    pub(crate) fn raw_buf(&self) -> &[u8] {
        &self.raw
    }

    /// Exposes the mutable raw socket read buffer retained across requests.
    #[cfg(feature = "resilience")]
    pub(crate) fn raw_buf_mut(&mut self) -> &mut Vec<u8> {
        &mut self.raw
    }

    /// Consumes `count` bytes from the front of the raw socket buffer.
    #[cfg(feature = "resilience")]
    pub(crate) fn drain_raw(&mut self, count: usize) {
        let bounded = count.min(self.raw.len());
        self.raw.drain(..bounded);
    }

    /// Returns `true` when no per-request value has been captured.
    #[must_use]
    pub fn is_view_empty(&self) -> bool {
        self.method.is_empty()
            && self.path.is_empty()
            && self.body.is_empty()
            && self.headers.is_empty()
            && self.params.is_empty()
    }

    /// Parses one buffered request against `pattern`, returning `false` when incomplete.
    ///
    /// Per-request values are reset first. On success one request is consumed;
    /// `:param` and `*rest` captures keep their exact path segments and header
    /// values keep their exact trimmed text.
    pub fn parse(&mut self, pattern: &str) -> bool {
        self.reset();
        let Some(head_end) = self.raw.windows(4).position(|w| w == b"\r\n\r\n") else {
            return false;
        };
        let Some(head) = self
            .raw
            .get(..head_end)
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
        else {
            return false;
        };
        let mut lines = head.split("\r\n");
        let Some(request_line) = lines.next() else {
            return false;
        };
        let mut tokens = request_line.split_whitespace();
        let Some(method) = tokens.next() else {
            return false;
        };
        let Some(path) = tokens.next() else {
            return false;
        };
        self.method.push_str(method);
        self.path.push_str(path);
        for line in lines {
            let Some((name, value)) = line.split_once(':') else {
                return false;
            };
            self.headers
                .insert(name.trim().to_ascii_lowercase(), value.trim().to_owned());
        }
        let body_len = match self.headers.get("content-length") {
            Some(value) => match value.parse::<usize>().ok() {
                Some(len) => len,
                None => return false,
            },
            None => 0,
        };
        let start = head_end + 4;
        let Some(end) = start.checked_add(body_len) else {
            return false;
        };
        let Some(body) = self.raw.get(start..end) else {
            return false;
        };
        self.body.extend_from_slice(body);
        self.capture_params(pattern);
        self.raw.drain(..end);
        true
    }

    /// Captures exact path segments named by `pattern` into the retained map.
    fn capture_params(&mut self, pattern: &str) {
        let pattern_parts: Vec<&str> = pattern.split('/').collect();
        let path_parts: Vec<&str> = self.path.split('/').collect();
        for (index, segment) in pattern_parts.iter().enumerate() {
            if let Some(name) = segment.strip_prefix(':') {
                if let Some(value) = path_parts.get(index) {
                    self.params.insert(String::from(name), String::from(*value));
                }
            } else if let Some(name) = segment.strip_prefix('*') {
                let tail = path_parts.get(index..).unwrap_or_default().join("/");
                self.params.insert(String::from(name), tail);
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIRST: &str = "POST /orders/42 HTTP/1.1\r\nhost: one.example\r\nx-token: Bearer AbC==\r\ncontent-length: 5\r\n\r\nhello";
    const SECOND: &str = "GET /users/7 HTTP/1.1\r\nhost: two.example\r\ncontent-length: 0\r\n\r\n";

    const _: () = {
        const fn assert_send<T: Send>() {}
        assert_send::<HttpKeepAliveBuffer>();
    };

    #[test]
    fn exact_values_survive_buffer_reuse() {
        let mut buffer = HttpKeepAliveBuffer::new();
        assert!(buffer.push(FIRST.as_bytes()));
        assert!(buffer.parse("/orders/:id"));
        let first = buffer.view();
        assert_eq!(first.method, "POST");
        assert_eq!(first.path, "/orders/42");
        assert_eq!(first.params.get("id").map(String::as_str), Some("42"));
        assert_eq!(first.headers.get("x-token").map(String::as_str), Some("Bearer AbC=="));
        assert_eq!(first.body, b"hello");
        let capacity = buffer.capacity();

        assert!(buffer.push(SECOND.as_bytes()));
        assert!(buffer.parse("/users/:user"));
        let second = buffer.view();
        assert_eq!(second.method, "GET", "method must not survive the boundary");
        assert_eq!(second.path, "/users/7");
        assert_eq!(second.params.get("user").map(String::as_str), Some("7"));
        assert!(second.params.get("id").is_none(), "prior :param key leaked");
        assert_eq!(second.params.len(), 1, "stale :param key survived");
        assert!(second.headers.get("x-token").is_none(), "prior header leaked");
        assert_eq!(second.headers.get("host").map(String::as_str), Some("two.example"));
        assert!(second.body.is_empty(), "prior body leaked");
        assert!(buffer.capacity() >= capacity, "scratch capacity must be reused");
    }

    #[test]
    fn partial_head_is_never_published() {
        let mut buffer = HttpKeepAliveBuffer::new();
        assert!(buffer.push(b"GET /orders/9 HTTP/1.1\r\nhost:"));
        assert!(!buffer.parse("/orders/:id"));
        assert!(buffer.is_view_empty(), "partial request must not expose values");
        assert!(buffer.push(b" three.example\r\ncontent-length: 0\r\n\r\n"));
        assert!(buffer.parse("/orders/:id"));
        assert_eq!(buffer.view().params.get("id").map(String::as_str), Some("9"));
        assert_eq!(buffer.view().headers.get("host").map(String::as_str), Some("three.example"));
    }

    #[test]
    fn wildcard_capture_keeps_exact_segments() {
        let mut buffer = HttpKeepAliveBuffer::new();
        assert!(buffer.push(b"GET /files/aBc%2F9/app.js HTTP/1.1\r\ncontent-length: 0\r\n\r\n"));
        assert!(buffer.parse("/files/*rest"));
        assert_eq!(
            buffer.view().params.get("rest").map(String::as_str),
            Some("aBc%2F9/app.js"),
            "wildcard capture must stay verbatim"
        );
    }

    #[test]
    fn oversized_block_is_rejected_without_buffering() {
        let mut buffer = HttpKeepAliveBuffer::new();
        let block = vec![b'x'; MAX_BUFFERED_BYTES + 1];
        assert!(!buffer.push(&block));
        assert!(buffer.raw.is_empty(), "rejected block must not be buffered");
    }

    #[test]
    fn pipeline_owns_an_independent_keepalive_buffer() {
        let mut pipeline = crate::pipeline::Pipeline::new();
        assert!(pipeline.keepalive().is_view_empty());
        assert!(pipeline.keepalive_mut().push(FIRST.as_bytes()));
        assert!(pipeline.keepalive_mut().parse("/orders/:id"));
        assert_eq!(pipeline.keepalive().view().params.get("id").map(String::as_str), Some("42"));
        let fresh = crate::pipeline::Pipeline::new();
        assert!(fresh.keepalive().is_view_empty(), "pipelines must not share buffers");
    }
}
