//! Immutable request view used by the operation pipeline.

use std::collections::BTreeMap;

use orion_contracts::{CallContext, OperationCall, OperationInvoker};

/// Where the operation call lives for a request view.
#[derive(Clone)]
enum CallSource<'a> {
    /// Borrowed from the caller's frame.
    Borrowed(&'a OperationCall),
    /// Owned by the view; `None` once the pipeline has taken it for invocation.
    Owned(Option<OperationCall>),
}

/// Empty call returned after the owned call has been taken for invocation.
static EMPTY_CALL: OperationCall = OperationCall {
    operation: String::new(),
    payload: Vec::new(),
    metadata: BTreeMap::new(),
};

/// Immutable request view supplied to [`crate::Pipeline::invoke`].
#[derive(Clone)]
pub struct PipelineRequest<'a> {
    ctx: &'a CallContext,
    call: CallSource<'a>,
    invoker: &'a dyn OperationInvoker,
    headers: &'a BTreeMap<String, String>,
    method: &'a str,
    path: &'a str,
    query: &'a str,
    host: Option<&'a str>,
    client_ip: Option<&'a str>,
    app_state: Option<std::sync::Arc<crate::state::AppState>>,
}

impl std::fmt::Debug for PipelineRequest<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PipelineRequest")
            .field("operation", &self.call().operation)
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
            call: CallSource::Borrowed(call),
            invoker,
            headers,
            method,
            path,
            query: "",
            host: None,
            client_ip: None,
            app_state: None,
        }
    }

    /// Creates a request view owning `call`, so the pipeline can move it
    /// into the invoker on the first attempt without cloning.
    pub(crate) fn new_owned(
        ctx: &'a CallContext,
        call: OperationCall,
        invoker: &'a dyn OperationInvoker,
        headers: &'a BTreeMap<String, String>,
        method: &'a str,
        path: &'a str,
    ) -> Self {
        Self {
            ctx,
            call: CallSource::Owned(Some(call)),
            invoker,
            headers,
            method,
            path,
            query: "",
            host: None,
            client_ip: None,
            app_state: None,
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

    /// Attaches the application state bag for stages and handlers.
    #[must_use]
    pub fn with_app_state(mut self, state: std::sync::Arc<crate::state::AppState>) -> Self {
        self.app_state = Some(state);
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

    /// Returns the application state bag attached to this request or to
    /// the call context, when configured.
    #[must_use]
    pub fn app_state(&self) -> Option<std::sync::Arc<crate::state::AppState>> {
        self.ctx
            .extension_state::<crate::state::DispatchExtensions>()
            .and_then(|extensions| extensions.app_state.clone())
            .or_else(|| self.app_state.clone())
    }

    /// Returns the namespaced backing state store attached to the call
    /// context, when configured.
    #[must_use]
    pub fn namespaced_state(&self) -> Option<crate::state::NamespacedStateStore> {
        self.ctx
            .extension_state::<crate::state::DispatchExtensions>()
            .and_then(|extensions| extensions.namespaced_state.clone())
    }

    /// Returns the trusted real client IP, when present.
    pub const fn client_ip(&self) -> Option<&'a str> {
        self.client_ip
    }

    /// Returns the operation call.
    pub const fn call(&self) -> &OperationCall {
        match &self.call {
            CallSource::Borrowed(call) => call,
            CallSource::Owned(Some(call)) => call,
            CallSource::Owned(None) => &EMPTY_CALL,
        }
    }

    /// Returns `true` when this view still owns its call ready to be taken.
    pub(crate) const fn has_owned_call(&self) -> bool {
        matches!(&self.call, CallSource::Owned(Some(_)))
    }

    /// Takes the owned call for invocation, leaving later `call()` reads on
    /// the empty sentinel. Returns `None` for borrowed views.
    pub(crate) fn take_call(&mut self) -> Option<OperationCall> {
        match &mut self.call {
            CallSource::Owned(slot) => slot.take(),
            CallSource::Borrowed(_) => None,
        }
    }

    /// Returns the registered operation invoker.
    pub const fn invoker(&self) -> &'a dyn OperationInvoker {
        self.invoker
    }

    /// Returns the request headers.
    pub const fn headers(&self) -> &'a BTreeMap<String, String> {
        self.headers
    }

    /// HTTP method token carried by this view.
    pub const fn method(&self) -> &'a str {
        self.method
    }

    /// Returns the request path.
    pub const fn path(&self) -> &'a str {
        self.path
    }

    /// Clones this request view with an updated effective [`CallContext`].
    pub(crate) fn with_ctx<'b>(&'b self, ctx: &'b CallContext) -> PipelineRequest<'b> {
        PipelineRequest {
            ctx,
            call: CallSource::Borrowed(self.call()),
            invoker: self.invoker,
            headers: self.headers,
            method: self.method,
            path: self.path,
            query: self.query,
            host: self.host,
            client_ip: self.client_ip,
            app_state: self.app_state.clone(),
        }
    }

    /// Consumes this request view with an updated effective [`CallContext`],
    /// moving an owned call (when present) into the new view.
    pub(crate) fn with_ctx_owned<'c>(self, ctx: &'c CallContext) -> PipelineRequest<'c>
    where
        'a: 'c,
    {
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
            app_state: self.app_state.clone(),
        }
    }
}
