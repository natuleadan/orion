//! Ergonomic multi-protocol [`TestClient`] bound to an isolated [`TestHarness`].

use orion_contracts::DomainError;

use crate::harness::{HarnessResponse, TestHarness};

/// Multi-protocol in-memory test client bound to a [`TestHarness`].
#[derive(Debug, Clone)]
pub struct TestClient<'a> {
    harness: &'a TestHarness,
    bearer_token: Option<String>,
}

impl<'a> TestClient<'a> {
    /// Creates a [`TestClient`] targeting `harness`.
    pub const fn new(harness: &'a TestHarness) -> Self {
        Self {
            harness,
            bearer_token: None,
        }
    }

    /// Attaches a bearer token for authorization boundary tests.
    #[must_use]
    pub fn with_bearer(mut self, token: impl Into<String>) -> Self {
        self.bearer_token = Some(token.into());
        self
    }

    /// Returns the attached bearer token, if any.
    pub fn bearer_token(&self) -> Option<&str> {
        self.bearer_token.as_deref()
    }

    /// Dispatches an in-memory REST request through the bound harness.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if the harness was shut down.
    pub fn rest<F>(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        handler: F,
    ) -> Result<HarnessResponse, DomainError>
    where
        F: FnOnce(&str, &str, &[u8]) -> HarnessResponse,
    {
        self.harness.request_rest(method, path, body, handler)
    }

    /// Dispatches a raw byte payload through the bound harness.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if the harness was shut down.
    pub fn raw<F>(&self, raw: &[u8], handler: F) -> Result<Vec<u8>, DomainError>
    where
        F: FnOnce(&[u8]) -> Vec<u8>,
    {
        self.harness.request_raw(raw, handler)
    }

    /// Dispatches an in-memory WebSocket frame exchange through the bound harness.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if the harness was shut down.
    pub fn wss<F>(
        &self,
        path: &str,
        outbound_frames: &[Vec<u8>],
        handler: F,
    ) -> Result<Vec<Vec<u8>>, DomainError>
    where
        F: FnOnce(&str, &[Vec<u8>]) -> Vec<Vec<u8>>,
    {
        self.harness.request_wss(path, outbound_frames, handler)
    }

    /// Dispatches an in-memory SSE stream exchange through the bound harness.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if the harness was shut down.
    pub fn sse<F>(
        &self,
        path: &str,
        last_event_id: Option<&str>,
        handler: F,
    ) -> Result<Vec<String>, DomainError>
    where
        F: FnOnce(&str, Option<&str>) -> Vec<String>,
    {
        self.harness.request_sse(path, last_event_id, handler)
    }

    /// Dispatches an in-memory gRPC unary call through the bound harness.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if the harness was shut down.
    pub fn grpc<F>(
        &self,
        service: &str,
        method: &str,
        payload: &[u8],
        handler: F,
    ) -> Result<HarnessResponse, DomainError>
    where
        F: FnOnce(&str, &str, &[u8]) -> HarnessResponse,
    {
        self.harness.request_grpc(service, method, payload, handler)
    }
}
