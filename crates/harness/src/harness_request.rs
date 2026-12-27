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

use orion_codec::json::{JsonValue, to_json_string};
use orion_contracts::{DomainError, ErrorKind};

use crate::harness::{HarnessResponse, TestHarness};

/// Typed conversion into a strict `orion-codec` [`JsonValue`] without `serde`.
pub trait ToJsonValue {
    /// Encodes `&self` into a [`JsonValue`].
    fn to_json(&self) -> JsonValue;
}

impl ToJsonValue for JsonValue {
    fn to_json(&self) -> JsonValue {
        self.clone()
    }
}

impl ToJsonValue for &str {
    fn to_json(&self) -> JsonValue {
        JsonValue::String(String::from(*self))
    }
}

impl ToJsonValue for String {
    fn to_json(&self) -> JsonValue {
        JsonValue::String(self.clone())
    }
}

impl ToJsonValue for i64 {
    fn to_json(&self) -> JsonValue {
        JsonValue::Integer(*self)
    }
}

impl ToJsonValue for u64 {
    fn to_json(&self) -> JsonValue {
        // JsonValue::Integer is i64, so values above i64::MAX saturate explicitly.
        JsonValue::Integer(i64::try_from(*self).unwrap_or(i64::MAX))
    }
}

impl ToJsonValue for bool {
    fn to_json(&self) -> JsonValue {
        JsonValue::Bool(*self)
    }
}

impl<T: ToJsonValue> ToJsonValue for Vec<T> {
    fn to_json(&self) -> JsonValue {
        JsonValue::Array(self.iter().map(ToJsonValue::to_json).collect())
    }
}

impl<T: ToJsonValue> ToJsonValue for BTreeMap<String, T> {
    fn to_json(&self) -> JsonValue {
        JsonValue::Object(
            self.iter()
                .map(|(k, v)| (k.clone(), v.to_json()))
                .collect(),
        )
    }
}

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
    deferred_error: Option<DomainError>,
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
            deferred_error: None,
        }
    }

    /// Adds or replaces one request header (name stored lowercase).
    ///
    /// Invalid header names or values containing CR/LF/NUL are recorded and
    /// reported on [`Self::send`].
    #[must_use]
    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        let name = name.into();
        let value = value.into();
        let bad = name.is_empty()
            || name.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0))
            || value.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0));
        if bad {
            if self.deferred_error.is_none() {
                self.deferred_error = Some(DomainError::new(
                    ErrorKind::InvalidInput,
                    "HARNESS_REQUEST_INVALID",
                    "invalid header name or value",
                ));
            }
        } else {
            self.headers.insert(name.to_ascii_lowercase(), value);
        }
        self
    }

    /// Sets a JSON request body via [`ToJsonValue`] and sets `content-type: application/json`.
    #[must_use]
    pub fn json_body<T: ToJsonValue>(mut self, value: &T) -> Self {
        match to_json_string(&value.to_json()) {
            Ok(encoded) => {
                self.body = encoded.into_bytes();
                self.headers
                    .insert(String::from("content-type"), String::from("application/json"));
            }
            Err(_) if self.deferred_error.is_none() => {
                self.deferred_error = Some(DomainError::new(
                    ErrorKind::InvalidInput,
                    "HARNESS_REQUEST_INVALID",
                    "failed to encode json request body",
                ));
            }
            Err(_) => {}
        }
        self
    }

    /// Appends multiple percent-encoded query pairs, recording deferred errors for empty keys.
    #[must_use]
    pub fn query_pairs(mut self, pairs: &[(&str, &str)]) -> Self {
        for &(name, value) in pairs {
            if name.is_empty() {
                if self.deferred_error.is_none() {
                    self.deferred_error = Some(DomainError::new(
                        ErrorKind::InvalidInput,
                        "HARNESS_REQUEST_INVALID",
                        "query parameter name must not be empty",
                    ));
                }
                continue;
            }
            self = self.query_param(name, value);
        }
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
    /// or `=` cannot inject extra parameters. Empty parameter names
    /// are recorded as deferred validation errors reported on [`Self::send`].
    #[must_use]
    pub fn query_param(mut self, name: &str, value: &str) -> Self {
        if name.is_empty() {
            if self.deferred_error.is_none() {
                self.deferred_error = Some(DomainError::new(
                    ErrorKind::InvalidInput,
                    "HARNESS_REQUEST_INVALID",
                    "query parameter name must not be empty",
                ));
            }
            return self;
        }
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
    /// Returns [`DomainError`] (`InvalidInput`, `HARNESS_REQUEST_INVALID`) on
    /// deferred builder validation errors or (`Unavailable`) if the harness was shut down.
    pub fn send<F>(self, handler: F) -> Result<HarnessResponse, DomainError>
    where
        F: FnOnce(&str, &str, &[u8], &BTreeMap<String, String>) -> HarnessResponse,
    {
        if let Some(err) = self.deferred_error {
            return Err(err);
        }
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
