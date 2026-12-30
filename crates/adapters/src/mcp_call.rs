//! JSON-RPC `tools/call` dispatch for the MCP adapter.

use std::collections::BTreeMap;

use orion_codec::json::{JsonValue, reject_unknown_fields, to_json_string};
use orion_contracts::UnknownFieldsPolicy;

use super::McpAdapter;
use super::mcp_session::as_str;
use super::schema;
use crate::mcp::JsonRpcErrorCode;

impl McpAdapter {
    pub(super) fn call_tool(
        &self,
        params: &JsonValue,
    ) -> Result<JsonValue, (JsonRpcErrorCode, &'static str)> {
        let JsonValue::Object(obj) = params else {
            return Err((JsonRpcErrorCode::InvalidParams, "invalid params"));
        };
        let Some(name) = obj.get("name").and_then(as_str) else {
            return Err((JsonRpcErrorCode::InvalidParams, "invalid params"));
        };
        let policy = self
            .tools
            .get(name)
            .ok_or((JsonRpcErrorCode::MethodNotFound, "tool not found"))?;
        if policy.unknown_fields == UnknownFieldsPolicy::Reject
            && reject_unknown_fields(params, &["name", "role", "arguments"]).is_err()
        {
            return Err((JsonRpcErrorCode::InvalidParams, "unknown tool field"));
        }
        let role = obj.get("role").and_then(as_str);
        let payload_len = to_json_string(params)
            .map_or(u64::MAX, |s| u64::try_from(s.len()).unwrap_or(u64::MAX));
        policy
            .check(role, policy.call_kind, payload_len)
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
        let value = handler.call(name, arguments).map_err(|err| {
            match err.rpc_class() {
                orion_contracts::RpcErrorClass::Domain => {
                    (JsonRpcErrorCode::InvalidParams, "tool domain error")
                }
                orion_contracts::RpcErrorClass::Internal | _ => {
                    (JsonRpcErrorCode::InternalError, "tool failed")
                }
            }
        })?;
        let text = to_json_string(&value).unwrap_or_default();
        let mut content = BTreeMap::new();
        content.insert(String::from("type"), JsonValue::String(String::from("text")));
        content.insert(String::from("text"), JsonValue::String(text));
        let mut result = BTreeMap::new();
        result.insert(
            String::from("content"),
            JsonValue::Array(vec![JsonValue::Object(content)]),
        );
        Ok(JsonValue::Object(result))
    }
}
