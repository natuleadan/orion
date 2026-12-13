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
