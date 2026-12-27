//! Typed resource/prompt descriptors and per-tool closure adapter for `McpAdapter`.

use std::collections::BTreeMap;

use orion_codec::json::JsonValue;
use orion_contracts::{DomainError, SchemaDescriptor};

use super::schema;
use crate::mcp::{ToolAccess, ToolPolicy};
use crate::mcp_adapter::ToolHandler;

/// Read-only resource entry exposed via MCP `resources/list`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpResource {
    /// Resource URI (e.g. `orion://schema/orders`).
    pub uri: String,
    /// Human-readable resource name.
    pub name: String,
    /// Optional MIME media type.
    pub mime_type: Option<String>,
}

/// Prompt template entry exposed via MCP `prompts/list`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpPrompt {
    /// Stable prompt identifier.
    pub name: String,
    /// Concise prompt description.
    pub description: String,
}

type ToolClosure = dyn Fn(&JsonValue) -> Result<JsonValue, DomainError> + Send + Sync;
pub(crate) type ResourceReader = Box<dyn Fn(&str) -> Result<String, DomainError> + Send + Sync>;
pub(crate) type PromptRenderer = Box<dyn Fn(&JsonValue) -> Result<String, DomainError> + Send + Sync>;

/// Adapter bridging closures into [`ToolHandler`].
pub(crate) struct ClosureToolHandler {
    func: Box<ToolClosure>,
}

impl ClosureToolHandler {
    pub(crate) fn new<F>(func: F) -> Self
    where
        F: Fn(&JsonValue) -> Result<JsonValue, DomainError> + Send + Sync + 'static,
    {
        Self { func: Box::new(func) }
    }
}

impl ToolHandler for ClosureToolHandler {
    fn call(&self, _name: &str, arguments: &JsonValue) -> Result<JsonValue, DomainError> {
        (self.func)(arguments)
    }
}

pub(crate) fn render_initialize(resources: &[McpResource], prompts: &[McpPrompt]) -> JsonValue {
    let mut capabilities = BTreeMap::new();
    capabilities.insert(String::from("tools"), JsonValue::Object(BTreeMap::new()));
    if !resources.is_empty() {
        capabilities.insert(String::from("resources"), JsonValue::Object(BTreeMap::new()));
    }
    if !prompts.is_empty() {
        capabilities.insert(String::from("prompts"), JsonValue::Object(BTreeMap::new()));
    }
    let mut info = BTreeMap::new();
    info.insert(String::from("name"), JsonValue::String(String::from("orion-mcp")));
    info.insert(String::from("version"), JsonValue::String(String::from("1.0.0")));
    let mut result = BTreeMap::new();
    result.insert(String::from("protocolVersion"), JsonValue::String(String::from("2024-11-05")));
    result.insert(String::from("capabilities"), JsonValue::Object(capabilities));
    result.insert(String::from("serverInfo"), JsonValue::Object(info));
    JsonValue::Object(result)
}

pub(crate) fn render_tools(
    tools: &BTreeMap<String, ToolPolicy>,
    schemas: &BTreeMap<String, &'static SchemaDescriptor>,
) -> JsonValue {
    let entries: Vec<JsonValue> = tools
        .iter()
        .map(|(name, policy)| {
            let mut obj = BTreeMap::new();
            obj.insert(String::from("name"), JsonValue::String(name.clone()));
            if let Some(description) = &policy.description {
                obj.insert(String::from("description"), JsonValue::String(description.clone()));
            }
            obj.insert(
                String::from("access"),
                JsonValue::String(match policy.access {
                    ToolAccess::ReadOnly => String::from("read"),
                    ToolAccess::ReadWrite => String::from("read-write"),
                }),
            );
            let input_schema = schemas
                .get(name)
                .map_or_else(schema::default_input_schema, |desc| schema::schema_to_json_schema(desc));
            obj.insert(String::from("inputSchema"), input_schema);
            JsonValue::Object(obj)
        })
        .collect();
    let mut wrapper = BTreeMap::new();
    wrapper.insert(String::from("tools"), JsonValue::Array(entries));
    JsonValue::Object(wrapper)
}

pub(crate) fn render_resources(resources: &[McpResource]) -> JsonValue {
    let entries = resources
        .iter()
        .map(|res| {
            let mut obj = BTreeMap::new();
            obj.insert(String::from("uri"), JsonValue::String(res.uri.clone()));
            obj.insert(String::from("name"), JsonValue::String(res.name.clone()));
            if let Some(mime) = &res.mime_type {
                obj.insert(String::from("mimeType"), JsonValue::String(mime.clone()));
            }
            JsonValue::Object(obj)
        })
        .collect();
    let mut wrapper = BTreeMap::new();
    wrapper.insert(String::from("resources"), JsonValue::Array(entries));
    JsonValue::Object(wrapper)
}

pub(crate) fn render_prompts(prompts: &[McpPrompt]) -> JsonValue {
    let entries = prompts
        .iter()
        .map(|prompt| {
            let mut obj = BTreeMap::new();
            obj.insert(String::from("name"), JsonValue::String(prompt.name.clone()));
            obj.insert(
                String::from("description"),
                JsonValue::String(prompt.description.clone()),
            );
            JsonValue::Object(obj)
        })
        .collect();
    let mut wrapper = BTreeMap::new();
    wrapper.insert(String::from("prompts"), JsonValue::Array(entries));
    JsonValue::Object(wrapper)
}

pub(crate) fn render_resource_read(uri: &str, mime_type: Option<&str>, text: &str) -> JsonValue {
    let mut item = BTreeMap::new();
    item.insert(String::from("uri"), JsonValue::String(String::from(uri)));
    if let Some(mime) = mime_type {
        item.insert(String::from("mimeType"), JsonValue::String(String::from(mime)));
    }
    item.insert(String::from("text"), JsonValue::String(String::from(text)));
    let mut wrapper = BTreeMap::new();
    wrapper.insert(String::from("contents"), JsonValue::Array(vec![JsonValue::Object(item)]));
    JsonValue::Object(wrapper)
}

pub(crate) fn render_prompt_get(description: &str, text: &str) -> JsonValue {
    let mut content = BTreeMap::new();
    content.insert(String::from("type"), JsonValue::String(String::from("text")));
    content.insert(String::from("text"), JsonValue::String(String::from(text)));
    let mut message = BTreeMap::new();
    message.insert(String::from("role"), JsonValue::String(String::from("user")));
    message.insert(String::from("content"), JsonValue::Object(content));
    let mut wrapper = BTreeMap::new();
    wrapper.insert(String::from("description"), JsonValue::String(String::from(description)));
    wrapper.insert(String::from("messages"), JsonValue::Array(vec![JsonValue::Object(message)]));
    JsonValue::Object(wrapper)
}

pub(crate) fn dispatch_resource_read(
    params: &JsonValue,
    resources: &[McpResource],
    readers: &BTreeMap<String, ResourceReader>,
) -> Result<JsonValue, (crate::mcp::JsonRpcErrorCode, &'static str)> {
    let JsonValue::Object(obj) = params else {
        return Err((crate::mcp::JsonRpcErrorCode::InvalidParams, "invalid params"));
    };
    if orion_codec::json::reject_unknown_fields(params, &["uri"]).is_err() {
        return Err((crate::mcp::JsonRpcErrorCode::InvalidParams, "unknown resource field"));
    }
    let Some(JsonValue::String(uri)) = obj.get("uri") else {
        return Err((crate::mcp::JsonRpcErrorCode::InvalidParams, "invalid params"));
    };
    let res = resources
        .iter()
        .find(|entry| entry.uri == *uri)
        .ok_or((crate::mcp::JsonRpcErrorCode::MethodNotFound, "resource not found"))?;
    let reader = readers
        .get(uri)
        .ok_or((crate::mcp::JsonRpcErrorCode::MethodNotFound, "no resource reader configured"))?;
    let text = reader(uri).map_err(|_err| (crate::mcp::JsonRpcErrorCode::InternalError, "resource read failed"))?;
    Ok(render_resource_read(uri, res.mime_type.as_deref(), &text))
}

pub(crate) fn dispatch_prompt_get(
    params: &JsonValue,
    prompts: &[McpPrompt],
    renderers: &BTreeMap<String, PromptRenderer>,
) -> Result<JsonValue, (crate::mcp::JsonRpcErrorCode, &'static str)> {
    let JsonValue::Object(obj) = params else {
        return Err((crate::mcp::JsonRpcErrorCode::InvalidParams, "invalid params"));
    };
    if orion_codec::json::reject_unknown_fields(params, &["name", "arguments"]).is_err() {
        return Err((crate::mcp::JsonRpcErrorCode::InvalidParams, "unknown prompt field"));
    }
    let Some(JsonValue::String(name)) = obj.get("name") else {
        return Err((crate::mcp::JsonRpcErrorCode::InvalidParams, "invalid params"));
    };
    let prompt = prompts
        .iter()
        .find(|entry| entry.name == *name)
        .ok_or((crate::mcp::JsonRpcErrorCode::MethodNotFound, "prompt not found"))?;
    let renderer = renderers
        .get(name)
        .ok_or((crate::mcp::JsonRpcErrorCode::MethodNotFound, "no prompt renderer configured"))?;
    let arguments = obj.get("arguments").unwrap_or(&JsonValue::Null);
    let text = renderer(arguments)
        .map_err(|_err| (crate::mcp::JsonRpcErrorCode::InternalError, "prompt render failed"))?;
    Ok(render_prompt_get(&prompt.description, &text))
}

/// Whether a JSON-RPC response value carries an `error` member.
pub(crate) fn is_error_response(value: &JsonValue) -> bool {
    matches!(value, JsonValue::Object(obj) if obj.contains_key("error"))
}

/// Runs one handler closure, converting a panic into an internal error.
pub(crate) fn guarded<F>(run: F) -> Result<JsonValue, (crate::mcp::JsonRpcErrorCode, &'static str)>
where
    F: FnOnce() -> Result<JsonValue, (crate::mcp::JsonRpcErrorCode, &'static str)>,
{
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(run)) {
        Ok(result) => result,
        Err(_) => Err((crate::mcp::JsonRpcErrorCode::InternalError, "handler panicked")),
    }
}

impl std::fmt::Debug for super::McpAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpAdapter")
            .field("tools", &self.tools.len())
            .field("session", &self.session)
            .field("handler", &self.handler.is_some())
            .finish_non_exhaustive()
    }
}
