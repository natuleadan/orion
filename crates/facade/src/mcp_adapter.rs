//! Real JSON-RPC 2.0 MCP adapter with guarded method dispatch.
//!
//! Parses strict JSON under explicit resource limits, applies the existing MCP
//! origin/session/batch guards, resolves `initialize`, `tools/list` and
//! `tools/call`, and emits canonical JSON-RPC error codes.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

use orion_codec::json::{
    JsonLimits, JsonValue, parse_json_with_limits, reject_unknown_fields, to_json_string,
};
use orion_contracts::{DomainError, ErrorKind, SchemaDescriptor, UnknownFieldsPolicy};
use orion_security::AllowedHosts;

use crate::mcp::{JsonRpcErrorCode, McpOriginGuard, ToolAccess, ToolCallKind, ToolPolicy};
use crate::mux::{HttpAdapterResponse, HttpProtocolAdapter, MatchPriority};

#[path = "mcp_schema.rs"]
pub mod schema;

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

impl std::fmt::Debug for McpAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpAdapter")
            .field("tools", &self.tools.len())
            .field("session", &self.session)
            .field("handler", &self.handler.is_some())
            .finish_non_exhaustive()
    }
}

/// MCP JSON-RPC adapter bound to origin, host, session and tool policies.
pub struct McpAdapter {
    guard: McpOriginGuard,
    tools: BTreeMap<String, ToolPolicy>,
    handler: Option<Box<dyn ToolHandler>>,
    session: Option<String>,
    limits: JsonLimits,
    schemas: BTreeMap<String, &'static SchemaDescriptor>,
    sequence: AtomicU64,
}

impl McpAdapter {
 /// Creates an adapter with the supplied request guard.
    #[must_use]
    pub fn new(guard: McpOriginGuard) -> Self {
        Self {
            guard,
            tools: BTreeMap::new(),
            handler: None,
            session: None,
            limits: JsonLimits::default(),
            schemas: BTreeMap::new(),
            sequence: AtomicU64::new(0),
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

        match value {
            JsonValue::Array(messages) => {
                let mut responses = Vec::new();
                for message in &messages {
                    if let Some(response) = self.dispatch(message) {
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
                Ok(McpResult {
                    body: encoded,
                    session_id: None,
                })
            }
            message => {
                let Some(response) = self.dispatch(&message) else {
                    return Ok(McpResult {
                        body: Vec::new(),
                        session_id: None,
                    });
                };
                let mut session_id = None;
                if is_initialize(&message) {
                    session_id = Some(self.next_session());
                }
                Ok(McpResult {
                    body: to_json_string(&response).unwrap_or_default().into_bytes(),
                    session_id,
                })
            }
        }
    }

    fn next_session(&self) -> String {
        let seq = self.sequence.fetch_add(1, Ordering::AcqRel);
        format!("mcp-session-{seq:016x}")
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
        let notification = !obj.contains_key("id");
        let method = obj.get("method").and_then(as_str).unwrap_or("");
        let params = obj.get("params").cloned().unwrap_or(JsonValue::Null);

        let result = match method {
            "initialize" => Ok(self.initialize_result()),
            "tools/list" => Ok(self.tools_result()),
            "tools/call" => self.call_tool(&params),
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

    #[expect(clippy::unused_self, reason = "kept as instance method for adapter composition")]
    fn initialize_result(&self) -> JsonValue {
        let mut capabilities = BTreeMap::new();
        capabilities.insert(String::from("tools"), JsonValue::Object(BTreeMap::new()));
        let mut info = BTreeMap::new();
        info.insert(String::from("name"), JsonValue::String(String::from("orion-mcp")));
        info.insert(String::from("version"), JsonValue::String(String::from("1.0.0")));
        let mut result = BTreeMap::new();
        result.insert(
            String::from("protocolVersion"),
            JsonValue::String(String::from("2024-11-05")),
        );
        result.insert(String::from("capabilities"), JsonValue::Object(capabilities));
        result.insert(String::from("serverInfo"), JsonValue::Object(info));
        JsonValue::Object(result)
    }

    fn tools_result(&self) -> JsonValue {
        let tools: Vec<JsonValue> = self
            .tools
            .iter()
            .map(|(name, policy)| {
                let mut obj = BTreeMap::new();
                obj.insert(String::from("name"), JsonValue::String(name.clone()));
                obj.insert(
                    String::from("access"),
                    JsonValue::String(match policy.access {
                        ToolAccess::ReadOnly => String::from("read"),
                        ToolAccess::ReadWrite => String::from("read-write"),
                    }),
                );
                JsonValue::Object(obj)
            })
            .collect();
        JsonValue::Array(tools)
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
        let kind = if matches!(name, "get" | "list" | "read") {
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
        let handler = self.handler.as_ref().ok_or((JsonRpcErrorCode::InternalError, "no tool handler"))?;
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
        if method.eq_ignore_ascii_case("POST") && path.contains("/mcp") {
            MatchPriority::Dedicated
        } else {
            MatchPriority::NoMatch
        }
    }

    fn routes_metadata(&self) -> &'static [(&'static str, &'static str)] {
        &[("POST", "/mcp")]
    }

    fn handle_http(
        &self,
        _method: &str,
        _path: &str,
        body: &[u8],
        headers: &BTreeMap<String, String>,
        _invoker: Option<&dyn orion_contracts::OperationInvoker>,
    ) -> Option<Result<HttpAdapterResponse, DomainError>> {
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
    let adapter = McpAdapter::new(McpOriginGuard::new(["https://app.example.com"]))
        .with_handler(Box::new(EchoToolHandler));
    let mut headers = BTreeMap::new();
    headers.insert(String::from("origin"), String::from("https://app.example.com"));
    headers.insert(String::from("host"), String::from("api.example.com"));
    let _ = adapter.handle(data, &headers);
}

fn is_initialize(value: &JsonValue) -> bool {
    matches!(value, JsonValue::Object(obj) if obj.get("method").and_then(as_str) == Some("initialize"))
}

fn ok_body(id: JsonValue, result: JsonValue) -> JsonValue {
    let mut obj = BTreeMap::new();
    obj.insert(String::from("jsonrpc"), JsonValue::String(String::from("2.0")));
    obj.insert(String::from("id"), id);
    obj.insert(String::from("result"), result);
    JsonValue::Object(obj)
}

fn error_value(id: JsonValue, code: JsonRpcErrorCode, message: &str) -> JsonValue {
    let numeric = match code {
        JsonRpcErrorCode::ParseError => -32_700,
        JsonRpcErrorCode::InvalidRequest => -32_600,
        JsonRpcErrorCode::MethodNotFound => -32_601,
        JsonRpcErrorCode::InvalidParams => -32_602,
        JsonRpcErrorCode::InternalError => -32_603,
    };
    let mut err = BTreeMap::new();
    err.insert(String::from("code"), JsonValue::Integer(numeric));
    err.insert(String::from("message"), JsonValue::String(String::from(message)));
    let mut obj = BTreeMap::new();
    obj.insert(String::from("jsonrpc"), JsonValue::String(String::from("2.0")));
    obj.insert(String::from("id"), id);
    obj.insert(String::from("error"), JsonValue::Object(err));
    JsonValue::Object(obj)
}

fn error_body(id: JsonValue, code: JsonRpcErrorCode, message: &str) -> Vec<u8> {
    to_json_string(&error_value(id, code, message))
        .unwrap_or_default()
        .into_bytes()
}

fn as_str(value: &JsonValue) -> Option<&str> {
    match value {
        JsonValue::String(s) => Some(s),
        _ => None,
    }
}

fn codec_failure() -> DomainError {
    DomainError::new(ErrorKind::InvalidInput, "MCP_INVALID_UTF8", "body is not utf-8")
}

fn count_batch_entries(body: &[u8]) -> usize {
    let mut top_is_array = false;
    let mut count = 0;
    let mut depth = 0_i32;
    let mut in_string = false;
    let mut escaped = false;
    for byte in body {
        if in_string {
            if escaped {
                escaped = false;
            } else if *byte == b'\\' {
                escaped = true;
            } else if *byte == b'"' {
                in_string = false;
            }
            continue;
        }
        match *byte {
            b'"' => in_string = true,
            b'[' | b'{' => {
                if depth == 0 {
                    top_is_array = *byte == b'[';
                    count = 1;
                }
                depth += 1;
            }
            b']' | b'}' => depth -= 1,
            b',' if depth == 1 && top_is_array => count += 1,
            _ => {}
        }
    }
    count
}
