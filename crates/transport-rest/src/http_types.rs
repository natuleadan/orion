//! Owned HTTP request/response exchange types for the REST pipeline.

use crate::method::HttpMethod;

/// Owned HTTP request fed into the pipeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    method: HttpMethod,
    path: String,
    query: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    pub(crate) now_ms: u64,
}
impl HttpRequest {
 /// Creates a request from its parts, copying borrowed views into owned storage.
    pub fn new(
        method: HttpMethod,
        path: &str,
        query: &str,
        headers: &[(String, String)],
        body: &[u8],
        now_ms: u64,
    ) -> Self {
        Self {
            method,
            path: String::from(path),
            query: String::from(query),
            headers: headers.to_vec(),
            body: body.to_vec(),
            now_ms,
        }
    }
 /// Returns the first value of a case-insensitive header.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
 /// HTTP verb carried by this request.
    pub const fn method(&self) -> HttpMethod {
        self.method
    }
 /// Returns the raw request path.
    pub fn path(&self) -> &str {
        &self.path
    }
 /// Returns the raw query string.
    pub fn query(&self) -> &str {
        &self.query
    }
 /// Returns all headers as stored.
    pub fn headers(&self) -> &[(String, String)] {
        &self.headers
    }
 /// Returns the buffered request body.
    pub fn body(&self) -> &[u8] {
        &self.body
    }
}
/// Owned HTTP response emitted by the pipeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    pub(crate) body: Vec<u8>,
}
impl HttpResponse {
    pub(crate) fn new(status: u16) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: Vec::new(),
        }
    }
    /// Builds a response from explicit status, headers, and body.
    #[must_use]
    pub fn from_parts(status: u16, headers: Vec<(String, String)>, body: Vec<u8>) -> Self {
        Self { status, headers, body }
    }
    /// Returns all headers as stored.
    #[must_use]
    pub fn headers(&self) -> &[(String, String)] {
        &self.headers
    }
    pub(crate) fn push_header(&mut self, name: &str, value: &str) {
        self.headers.push((String::from(name), String::from(value)));
    }
 /// Returns the status code.
    pub const fn status(&self) -> u16 {
        self.status
    }
 /// Exposes the serialized response bytes.
    pub fn body(&self) -> &[u8] {
        &self.body
    }
 /// Returns the first value of a case-insensitive response header.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}
