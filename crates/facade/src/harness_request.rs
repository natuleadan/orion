//! Header-carrying dispatch variant and chainable request adapter
//! over the harness.
//!
//! [`TestHarness::request_rest_with_headers`] is the additive
//! sibling of `request_rest`: the handler closure receives the
//! request headers map alongside method, path and body, so tests
//! can exercise header-driven behavior (authorization, content
//! negotiation) through the same in-process dispatch.
//! [`HarnessRequest`] chains method, path, headers, bearer token,
//! query parameters and body into one `send`.

use std::collections::BTreeMap;

use orion_contracts::DomainError;

use crate::harness::{HarnessResponse, TestHarness};

impl TestHarness {
    /// Executes an in-memory REST request through `handler`, passing
    /// `headers` to the handler closure, rejecting calls after shutdown.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`Unavailable`) if the harness was shut down.
    pub fn request_rest_with_headers<F>(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        headers: &BTreeMap<String, String>,
        handler: F,
    ) -> Result<HarnessResponse, DomainError>
    where
        F: FnOnce(&str, &str, &[u8], &BTreeMap<String, String>) -> HarnessResponse,
    {
        self.ensure_active()?;
        Ok(handler(method, path, body, headers))
    }
}

/// Chainable request being assembled against a [`TestHarness`].
///
/// Built directly with [`HarnessRequest::new`] or through
/// `TestClient::request`, which presets the client bearer token.
pub struct HarnessRequest<'a> {
    harness: &'a TestHarness,
    method: String,
    path: String,
    body: Vec<u8>,
    headers: BTreeMap<String, String>,
}

impl core::fmt::Debug for HarnessRequest<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HarnessRequest")
            .field("method", &self.method)
            .field("path", &self.path)
            .field("headers", &self.headers.len())
            .finish_non_exhaustive()
    }
}

impl<'a> HarnessRequest<'a> {
    /// Starts a request against `harness` with no headers and empty body.
    #[must_use]
    pub fn new(
        harness: &'a TestHarness,
        method: impl Into<String>,
        path: impl Into<String>,
    ) -> Self {
        Self {
            harness,
            method: method.into(),
            path: path.into(),
            body: Vec::new(),
            headers: BTreeMap::new(),
        }
    }

    /// Adds or replaces one request header (name stored lowercase).
    #[must_use]
    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.insert(name.into().to_ascii_lowercase(), value.into());
        self
    }

    /// Sets the `authorization` header to `Bearer {token}`.
    #[must_use]
    pub fn bearer(self, token: impl Into<String>) -> Self {
        self.header("authorization", format!("Bearer {}", token.into()))
    }

    /// Sets the request body.
    #[must_use]
    pub fn body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = body.into();
        self
    }

    /// Appends one percent-encoded query parameter to the path.
    ///
    /// Names and values keep the RFC 3986 unreserved set as-is and
    /// percent-encode every other byte, so a value containing `&`
    /// or `=` cannot inject extra parameters.
    #[must_use]
    pub fn query_param(mut self, name: &str, value: &str) -> Self {
        let separator = if self.path.contains('?') { '&' } else { '?' };
        self.path.push(separator);
        self.path.push_str(&percent_encode(name));
        self.path.push('=');
        self.path.push_str(&percent_encode(value));
        self
    }

    /// Returns the assembled method.
    #[must_use]
    pub fn method(&self) -> &str {
        &self.method
    }

    /// Returns the assembled path, including any query parameters.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Returns the assembled headers.
    #[must_use]
    pub fn headers(&self) -> &BTreeMap<String, String> {
        &self.headers
    }

    /// Dispatches the assembled request through `handler`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`Unavailable`) if the harness was shut down.
    pub fn send<F>(self, handler: F) -> Result<HarnessResponse, DomainError>
    where
        F: FnOnce(&str, &str, &[u8], &BTreeMap<String, String>) -> HarnessResponse,
    {
        self.harness
            .request_rest_with_headers(&self.method, &self.path, &self.body, &self.headers, handler)
    }
}

fn percent_encode(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(char::from(byte));
            }
            _ => {
                out.push('%');
                out.push(char::from(HEX[usize::from(byte >> 4)]));
                out.push(char::from(HEX[usize::from(byte & 0x0f)]));
            }
        }
    }
    out
}
