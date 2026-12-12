//! Immutable request view used by the operation pipeline.

use std::collections::BTreeMap;

use orion_contracts::{CallContext, OperationCall, OperationInvoker};

/// Immutable request view supplied to [`crate::Pipeline::invoke`].
#[derive(Clone)]
pub struct PipelineRequest<'a> {
    ctx: &'a CallContext,
    call: &'a OperationCall,
    invoker: &'a dyn OperationInvoker,
    headers: &'a BTreeMap<String, String>,
    method: &'a str,
    path: &'a str,
    query: &'a str,
    host: Option<&'a str>,
    client_ip: Option<&'a str>,
}

impl std::fmt::Debug for PipelineRequest<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PipelineRequest")
            .field("operation", &self.call.operation)
            .field("method", &self.method)
            .field("path", &self.path)
            .field("header_count", &self.headers.len())
            .finish_non_exhaustive()
    }
}

impl<'a> PipelineRequest<'a> {
    /// Creates a request view.
    pub const fn new(
        ctx: &'a CallContext,
        call: &'a OperationCall,
        invoker: &'a dyn OperationInvoker,
        headers: &'a BTreeMap<String, String>,
        method: &'a str,
        path: &'a str,
    ) -> Self {
        Self {
            ctx,
            call,
            invoker,
            headers,
            method,
            path,
            query: "",
            host: None,
            client_ip: None,
        }
    }

    /// Attaches the raw query string (no percent-decoding).
    #[must_use]
    pub const fn with_query(mut self, query: &'a str) -> Self {
        self.query = query;
        self
    }

    /// Returns the raw query string (`""` when the transport did not supply one).
    #[must_use]
    pub const fn query(&self) -> &'a str {
        self.query
    }

    /// Attaches the validated `Host` value.
    #[must_use]
    pub const fn with_host(mut self, host: &'a str) -> Self {
        self.host = Some(host);
        self
    }

    /// Attaches the real client IP extracted from trusted proxies.
    #[must_use]
    pub const fn with_client_ip(mut self, ip: &'a str) -> Self {
        self.client_ip = Some(ip);
        self
    }

    /// Returns the call context.
    pub const fn ctx(&self) -> &'a CallContext {
        self.ctx
    }

    /// Returns the validated `Host`, when present.
    pub const fn host(&self) -> Option<&'a str> {
        self.host
    }

    /// Returns the trusted real client IP, when present.
    pub const fn client_ip(&self) -> Option<&'a str> {
        self.client_ip
    }

    /// Returns the operation call.
    pub const fn call(&self) -> &'a OperationCall {
        self.call
    }

    /// Returns the registered operation invoker.
    pub const fn invoker(&self) -> &'a dyn OperationInvoker {
        self.invoker
    }

    /// Returns the request headers.
    pub const fn headers(&self) -> &'a BTreeMap<String, String> {
        self.headers
    }

    /// Returns the request method.
    pub const fn method(&self) -> &'a str {
        self.method
    }

    /// Returns the request path.
    pub const fn path(&self) -> &'a str {
        self.path
    }

    /// Clones this request view with an updated effective [`CallContext`].
    pub(crate) const fn with_ctx<'b>(&'b self, ctx: &'b CallContext) -> PipelineRequest<'b> {
        PipelineRequest {
            ctx,
            call: self.call,
            invoker: self.invoker,
            headers: self.headers,
            method: self.method,
            path: self.path,
            query: self.query,
            host: self.host,
            client_ip: self.client_ip,
        }
    }
}
