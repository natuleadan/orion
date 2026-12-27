//! Real JSON-RPC 2.0 MCP adapter with guarded method dispatch.
//!
//! Parses strict JSON under explicit resource limits, applies the existing MCP
//! origin/session/batch guards, resolves `initialize`, `tools/list` and
//! `tools/call`, and emits canonical JSON-RPC error codes.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use orion_codec::json::{
    JsonLimits, JsonValue, parse_json_with_limits, reject_unknown_fields, to_json_string,
};
use orion_contracts::{DomainError, ErrorKind, SchemaDescriptor, UnknownFieldsPolicy};
use orion_security::AllowedHosts;

use crate::mcp::{JsonRpcErrorCode, McpOriginGuard, ToolCallKind, ToolPolicy};
use self::mcp_session::{
    McpSessionStore, as_str, codec_failure, count_batch_entries, error_body, error_value,
    fuzz_parse_mcp_impl, is_initialize, ok_body,
};
use orion_mux::mux::{HttpAdapterResponse, HttpProtocolAdapter, MatchPriority};

#[path = "mcp_stream.rs"]
mod stream_impl;
#[path = "mcp_registry.rs"]
mod mcp_registry;
#[path = "mcp_schema.rs"]
pub mod schema;
#[path = "mcp_session.rs"]
mod mcp_session;

pub use mcp_registry::{McpPrompt, McpResource};

/// Serialized MCP result together with an optional session header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpResult {
 /// JSON-RPC response body (empty for notifications).
    pub body: Vec<u8>,
 /// Value for the `Mcp-Session-Id` response header.
    pub session_id: Option<String>,
}

/// Pluggable tool executor invoked by `tools/call`.
pub trait ToolHandler: Send + Sync {
 /// Executes a named tool with its arguments object.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when tool execution fails.
    fn call(&self, name: &str, arguments: &JsonValue) -> Result<JsonValue, DomainError>;
}

/// Echo tool used for deterministic adapters and tests.
#[derive(Debug, Default, Clone, Copy)]
pub struct EchoToolHandler;

impl ToolHandler for EchoToolHandler {
    fn call(&self, _name: &str, arguments: &JsonValue) -> Result<JsonValue, DomainError> {
        let mut obj = BTreeMap::new();
        obj.insert(String::from("echo"), arguments.clone());
        Ok(JsonValue::Object(obj))
    }
}

/// MCP JSON-RPC adapter bound to origin, host, session and tool policies.
pub struct McpAdapter {
    guard: McpOriginGuard,
    tools: BTreeMap<String, ToolPolicy>,
    tool_handlers: BTreeMap<String, Box<dyn ToolHandler>>,
    handler: Option<Box<dyn ToolHandler>>,
    resources: Vec<McpResource>,
    prompts: Vec<McpPrompt>,
    resource_readers: BTreeMap<String, mcp_registry::ResourceReader>,
    prompt_renderers: BTreeMap<String, mcp_registry::PromptRenderer>,
    session: Option<String>,
    limits: JsonLimits,
    schemas: BTreeMap<String, &'static SchemaDescriptor>,
    sessions: McpSessionStore,
    require_session: bool,
    notifications: Arc<Mutex<BTreeMap<String, VecDeque<String>>>>,
    notification_capacity: usize,
}

impl McpAdapter {
 /// Creates an adapter with the supplied request guard.
    #[must_use]
    pub fn new(guard: McpOriginGuard) -> Self {
        Self {
            guard,
            tools: BTreeMap::new(),
            tool_handlers: BTreeMap::new(),
            handler: None,
            resources: Vec::new(),
            prompts: Vec::new(),
            resource_readers: BTreeMap::new(),
            prompt_renderers: BTreeMap::new(),
            session: None,
            limits: JsonLimits::default(),
            schemas: BTreeMap::new(),
            sessions: McpSessionStore::new(),
            require_session: false,
            notifications: Arc::new(Mutex::new(BTreeMap::new())), notification_capacity: 128,
        }
    }

 /// Adds an anti-DNS-rebinding host policy.
    #[must_use]
    pub fn with_allowed_hosts(mut self, hosts: AllowedHosts) -> Self {
        self.guard = self.guard.clone().with_allowed_hosts(hosts);
        self
    }

 /// Registers a tool and its access policy.
    #[must_use]
    pub fn with_tool(mut self, name: impl Into<String>, policy: ToolPolicy) -> Self {
        self.tools.insert(name.into(), policy);
        self
    }

    /// Registers a guarded tool together with its dedicated closure handler.
    #[must_use]
    pub fn with_tool_fn<F>(mut self, name: impl Into<String>, policy: ToolPolicy, handler: F) -> Self
    where
        F: Fn(&JsonValue) -> Result<JsonValue, DomainError> + Send + Sync + 'static,
    {
        let key = name.into();
        self.tools.insert(key.clone(), policy);
        self.tool_handlers.insert(key, Box::new(mcp_registry::ClosureToolHandler::new(handler)));
        self
    }

    /// Registers a read-only resource entry returned by `resources/list`.
    #[must_use]
    pub fn with_resource(mut self, resource: McpResource) -> Self {
        self.resources.push(resource);
        self
    }

    /// Registers a prompt descriptor returned by `prompts/list`.
    #[must_use]
    pub fn with_prompt(mut self, prompt: McpPrompt) -> Self {
        self.prompts.push(prompt);
        self
    }

    /// Registers a read-only resource together with its `resources/read` handler.
    #[must_use]
    pub fn with_resource_reader<F>(mut self, resource: McpResource, reader: F) -> Self
    where
        F: Fn(&str) -> Result<String, DomainError> + Send + Sync + 'static,
    {
        let uri = resource.uri.clone();
        if !self.resources.iter().any(|existing| existing.uri == uri) {
            self.resources.push(resource);
        }
        self.resource_readers.insert(uri, Box::new(reader));
        self
    }

    /// Registers a prompt descriptor together with its `prompts/get` renderer.
    #[must_use]
    pub fn with_prompt_renderer<F>(mut self, prompt: McpPrompt, renderer: F) -> Self
    where
        F: Fn(&JsonValue) -> Result<String, DomainError> + Send + Sync + 'static,
    {
        let name = prompt.name.clone();
        if !self.prompts.iter().any(|existing| existing.name == name) {
            self.prompts.push(prompt);
        }
        self.prompt_renderers.insert(name, Box::new(renderer));
        self
    }

 /// Registers the tool executor.
    #[must_use]
    pub fn with_handler(mut self, handler: Box<dyn ToolHandler>) -> Self {
        self.handler = Some(handler);
        self
    }

 /// Pins the adapter to an expected `Mcp-Session-Id`.
    #[must_use]
    pub fn with_session(mut self, session: impl Into<String>) -> Self {
        self.session = Some(session.into());
        self
    }

 /// Sets the TTL for adapter-managed MCP sessions.
    #[must_use]
    pub fn with_session_ttl(mut self, ttl: Duration) -> Self {
        self.sessions.set_ttl(ttl);
        self
    }

 /// Sets the maximum active sessions tracked by the adapter.
    #[must_use]
    pub fn with_max_sessions(mut self, max_sessions: usize) -> Self {
        self.sessions.set_max_sessions(max_sessions);
        self
    }

 /// Requires an issued `Mcp-Session-Id` on every request after `initialize`.
    #[must_use]
    pub const fn with_session_required(mut self) -> Self {
        self.require_session = true;
        self
    }

 /// Revokes an active adapter-issued session identifier.
    pub fn revoke_session(&self, session_id: &str) -> bool {
        if let Ok(mut buckets) = self.notifications.lock() {
            buckets.remove(session_id);
        }
        self.sessions.revoke(session_id)
    }

 /// Replaces the JSON parser limits.
    #[must_use]
    pub const fn with_limits(mut self, limits: JsonLimits) -> Self {
        self.limits = limits;
        self
    }

 /// Sets the maximum accepted raw request body in bytes.
    #[must_use]
    pub const fn with_max_bytes(mut self, max_bytes: usize) -> Self {
        self.limits.max_bytes = max_bytes;
        self
    }

 /// Binds a static argument schema to a registered tool.
    #[must_use]
    pub fn with_schema(
        mut self,
        name: impl Into<String>,
        descriptor: &'static SchemaDescriptor,
    ) -> Self {
        self.schemas.insert(name.into(), descriptor);
        self
    }

 /// Handles a raw JSON-RPC body and returns its serialized response.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when the origin, host, session or batch guard
    /// rejects the request before method dispatch.
    pub fn handle(
        &self,
        body: &[u8],
        headers: &BTreeMap<String, String>,
    ) -> Result<McpResult, DomainError> {
        let batch_len = count_batch_entries(body);
        self.guard.validate_request(
            headers.get("host").map(String::as_str),
            headers.get("origin").map(String::as_str),
            self.session.as_deref(),
            headers.get("mcp-session-id").map(String::as_str),
            batch_len,
        )?;

        let text = std::str::from_utf8(body).map_err(|_err| codec_failure())?;
        let Ok(value) = parse_json_with_limits(text, self.limits) else {
            return Ok(McpResult {
                body: error_body(JsonValue::Null, JsonRpcErrorCode::ParseError, "parse error"),
                session_id: None,
            });
        };

        let supplied_session = headers.get("mcp-session-id").map(String::as_str);
        if self.session.is_none()
            && let Some(sid) = supplied_session
            && !self.sessions.validate(sid)
        {
            self.sessions.prune_buckets(&self.notifications);
            return Err(DomainError::new(
                ErrorKind::Forbidden,
                "MCP_SESSION_INVALID",
                "invalid or expired mcp session",
            ));
        }
        let has_init = match &value {
            JsonValue::Array(items) => items.iter().any(is_initialize),
            other => is_initialize(other),
        };
        if self.session.is_none() && self.require_session && supplied_session.is_none() && !has_init {
            return Err(DomainError::new(
                ErrorKind::Forbidden,
                "MCP_SESSION_MISSING",
                "mcp-session-id header required",
            ));
        }

        match value {
            JsonValue::Array(messages) => {
                if messages.is_empty() {
                    // An empty batch is a single invalid request, not an empty reply.
                    return Ok(McpResult { body: error_body(JsonValue::Null, JsonRpcErrorCode::InvalidRequest, "invalid request"), session_id: None });
                }
                let mut responses = Vec::new();
                let mut issued_init = false;
                for message in &messages {
                    if let Some(response) = self.dispatch(message) {
                        if is_initialize(message) && !mcp_registry::is_error_response(&response) {
                            issued_init = true;
                        }
                        responses.push(response);
                    }
                }
                let encoded = if responses.is_empty() {
                    Vec::new()
                } else {
                    to_json_string(&JsonValue::Array(responses))
                        .unwrap_or_default()
                        .into_bytes()
                };
                let session_id = if issued_init { Some(self.sessions.issue()?) } else { None };
                Ok(McpResult { body: encoded, session_id })
            }
            message => {
                let Some(response) = self.dispatch(&message) else {
                    return Ok(McpResult {
                        body: Vec::new(),
                        session_id: None,
                    });
                };
                let session_id = if is_initialize(&message) && !mcp_registry::is_error_response(&response) {
                    Some(self.sessions.issue()?)
                } else {
                    None
                };
                Ok(McpResult {
                    body: to_json_string(&response).unwrap_or_default().into_bytes(),
                    session_id,
                })
            }
        }
    }

    fn dispatch(&self, message: &JsonValue) -> Option<JsonValue> {
        if reject_unknown_fields(message, &["jsonrpc", "method", "params", "id"]).is_err() {
            return Some(error_value(
                JsonValue::Null,
                JsonRpcErrorCode::InvalidParams,
                "unknown field",
            ));
        }
        let JsonValue::Object(obj) = message else {
            return Some(error_value(
                JsonValue::Null,
                JsonRpcErrorCode::InvalidRequest,
                "invalid request",
            ));
        };
        if obj.get("jsonrpc").and_then(as_str) != Some("2.0") {
            return Some(error_value(
                JsonValue::Null,
                JsonRpcErrorCode::InvalidRequest,
                "invalid request",
            ));
        }
        let id = obj.get("id").cloned().unwrap_or(JsonValue::Null);
        if !matches!(id, JsonValue::Null | JsonValue::String(_) | JsonValue::Integer(_) | JsonValue::Float(_) | JsonValue::RawNumber(_)) {
            return Some(error_value(JsonValue::Null, JsonRpcErrorCode::InvalidRequest, "invalid id"));
        }
        let notification = !obj.contains_key("id");
        let method = obj.get("method").and_then(as_str).unwrap_or("");
        let params = obj.get("params").cloned().unwrap_or(JsonValue::Null);

        let result = match method {
            "initialize" => Ok(mcp_registry::render_initialize(&self.resources, &self.prompts)),
            "tools/list" => Ok(mcp_registry::render_tools(&self.tools, &self.schemas)),
            "tools/call" => mcp_registry::guarded(|| self.call_tool(&params)),
            "resources/list" => Ok(mcp_registry::render_resources(&self.resources)),
            "resources/read" => mcp_registry::guarded(|| mcp_registry::dispatch_resource_read(&params, &self.resources, &self.resource_readers)),
            "prompts/list" => Ok(mcp_registry::render_prompts(&self.prompts)),
            "prompts/get" => mcp_registry::guarded(|| mcp_registry::dispatch_prompt_get(&params, &self.prompts, &self.prompt_renderers)),
            _ => Err((JsonRpcErrorCode::MethodNotFound, "method not found")),
        };
        if notification {
            return None;
        }
        match result {
            Ok(value) => Some(ok_body(id, value)),
            Err((code, msg)) => Some(error_value(id, code, msg)),
        }
    }

    fn call_tool(&self, params: &JsonValue) -> Result<JsonValue, (JsonRpcErrorCode, &'static str)> {
        let JsonValue::Object(obj) = params else {
            return Err((JsonRpcErrorCode::InvalidParams, "invalid params"));
        };
        let Some(name) = obj.get("name").and_then(as_str) else {
            return Err((JsonRpcErrorCode::InvalidParams, "invalid params"));
        };
        let policy = self.tools.get(name).ok_or((JsonRpcErrorCode::MethodNotFound, "tool not found"))?;
        if policy.unknown_fields == UnknownFieldsPolicy::Reject
            && reject_unknown_fields(params, &["name", "role", "arguments"]).is_err()
        {
            return Err((JsonRpcErrorCode::InvalidParams, "unknown tool field"));
        }
        let kind = if matches!(name, "get" | "list" | "read")
            || name.starts_with("get_")
            || name.starts_with("list_")
            || name.starts_with("read_")
        {
            ToolCallKind::Read
        } else {
            ToolCallKind::Write
        };
        let role = obj.get("role").and_then(as_str);
        let payload_len = to_json_string(params).map_or(u64::MAX, |s| u64::try_from(s.len()).unwrap_or(u64::MAX));
        policy
            .check(role, kind, payload_len)
            .map_err(|_err| (JsonRpcErrorCode::InvalidParams, "tool policy rejected"))?;
        let arguments = obj.get("arguments").unwrap_or(&JsonValue::Null);
        if let Some(descriptor) = self.schemas.get(name) {
            schema::validate_arguments(descriptor, arguments)
                .map_err(|_violation| (JsonRpcErrorCode::InvalidParams, "schema violation"))?;
        }
        let handler = self
            .tool_handlers
            .get(name)
            .or(self.handler.as_ref())
            .ok_or((JsonRpcErrorCode::InternalError, "no tool handler"))?;
        let value = handler.call(name, arguments).map_err(|_err| (JsonRpcErrorCode::InternalError, "tool failed"))?;
        let text = to_json_string(&value).unwrap_or_default();
        let mut content = BTreeMap::new();
        content.insert(String::from("type"), JsonValue::String(String::from("text")));
        content.insert(String::from("text"), JsonValue::String(text));
        let mut result = BTreeMap::new();
        result.insert(String::from("content"), JsonValue::Array(vec![JsonValue::Object(content)]));
        Ok(JsonValue::Object(result))
    }
}

impl HttpProtocolAdapter for McpAdapter {
    fn name(&self) -> &'static str {
        "mcp"
    }

    fn matches_http(&self, method: &str, path: &str, _upgrade: Option<&str>) -> MatchPriority {
        if (method.eq_ignore_ascii_case("POST") || method.eq_ignore_ascii_case("DELETE") || method.eq_ignore_ascii_case("GET")) && path.contains("/mcp") {
            MatchPriority::Dedicated
        } else {
            MatchPriority::NoMatch
        }
    }

    fn routes_metadata(&self) -> &'static [(&'static str, &'static str)] {
        &[("POST", "/mcp"), ("DELETE", "/mcp"), ("GET", "/mcp")]
    }

    fn handle_http(
        &self,
        method: &str,
        _path: &str,
        body: &[u8],
        headers: &BTreeMap<String, String>,
        _invoker: Option<&dyn orion_contracts::OperationInvoker>,
    ) -> Option<Result<HttpAdapterResponse, DomainError>> {
        if method.eq_ignore_ascii_case("GET") { return Some(self.handle_stream_get(headers)); }
        if method.eq_ignore_ascii_case("DELETE") {
            let sid = headers.get("mcp-session-id").map(String::as_str);
            if let Err(err) = self.guard.validate_request(
                headers.get("host").map(String::as_str),
                headers.get("origin").map(String::as_str),
                None,
                None,
                0,
            ) {
                return Some(Err(err));
            }
            let revoked = sid.is_some_and(|id| self.revoke_session(id));
            return Some(Ok(HttpAdapterResponse {
                status: if revoked { 204 } else { 404 },
                body: Vec::new(),
                headers: BTreeMap::new(),
            }));
        }
        Some(self.handle(body, headers).map(|result| {
            let mut response_headers = BTreeMap::new();
            response_headers.insert(String::from("content-type"), String::from("application/json"));
            if let Some(session) = result.session_id {
                response_headers.insert(String::from("mcp-session-id"), session);
            }
            HttpAdapterResponse {
                status: if result.body.is_empty() { 202 } else { 200 },
                body: result.body,
                headers: response_headers,
            }
        }))
    }
}

/// Deterministic fuzz entry for the MCP JSON-RPC parser.
pub fn fuzz_parse_mcp(data: &[u8]) {
    fuzz_parse_mcp_impl(data);
}
