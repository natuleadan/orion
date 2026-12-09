//! Model Context Protocol adapter behavior: schema validation, JSON-RPC codes, and origin policy.

use std::collections::BTreeMap;
use orion_codec::json::{JsonValue, to_json_string};
use orion_contracts::{FieldDescriptor, Presence, PrimitiveKind, ProjectionRole, SchemaDescriptor, SchemaNode, Sensitivity, UnknownFieldsPolicy};
use orion_facade::mcp_adapter::schema::{ViolationKind, validate_arguments};
use orion_facade::{EchoToolHandler, McpAdapter, McpOriginGuard, ToolAccess, ToolPolicy};

const ID_NODE: SchemaNode = SchemaNode::Primitive(PrimitiveKind::Str);

const ID_FIELDS: [FieldDescriptor; 1] = [FieldDescriptor { name: "id", alias: None, schema: &ID_NODE, presence: Presence::Required, sensitivity: Sensitivity::Normal, constraints: &[], default_value: None, min_role: ProjectionRole::Public }];

const ID_SCHEMA: SchemaDescriptor = SchemaDescriptor { name: "thing", unknown_fields: UnknownFieldsPolicy::Reject, fields: &ID_FIELDS };

#[test] fn mcp_schema_violation_returns_invalid_params() {
    assert_eq!(validate_arguments(&ID_SCHEMA, &JsonValue::Null).expect_err("not an object").kind(), ViolationKind::NotAnObject, "root must be object");
    let mut args = BTreeMap::new(); args.insert(String::from("name"), JsonValue::String(String::from("echo"))); args.insert(String::from("arguments"), JsonValue::Null);
    let mut call = BTreeMap::new(); call.insert(String::from("jsonrpc"), JsonValue::String(String::from("2.0")));
    call.insert(String::from("method"), JsonValue::String(String::from("tools/call")));
    call.insert(String::from("id"), JsonValue::Integer(1)); call.insert(String::from("params"), JsonValue::Object(args));
    let body = to_json_string(&JsonValue::Object(call)).expect("json body");
    let adapter = McpAdapter::new(McpOriginGuard::new(["https://app.example.com"])).with_tool("echo", ToolPolicy::new(None::<String>, ToolAccess::ReadWrite, 4_096)).with_schema("echo", &ID_SCHEMA).with_handler(Box::new(EchoToolHandler));
    let headers = BTreeMap::from([(String::from("origin"), String::from("https://app.example.com"))]);
    let result = adapter.handle(body.as_bytes(), &headers).expect("dispatch"); let text = String::from_utf8(result.body).expect("response utf8");
    assert!(text.contains("-32602") && text.contains("schema violation"), "schema violation uses invalid params"); }

#[test] #[expect(clippy::as_conversions, reason = "discriminant is the JSON-RPC 2.0 wire code")] fn jsonrpc_codes_and_mcp_origin_guard() {
 assert_eq!(orion_facade::JsonRpcErrorCode::ParseError as i32, -32_700, "parse error code");
 assert_eq!(orion_facade::JsonRpcErrorCode::InvalidParams as i32, -32_602, "invalid params code"); let guard = orion_facade::McpOriginGuard::new(["https://app.example"]);
 assert!(guard.validate_origin(Some("https://app.example")).is_ok(), "allowed origin"); assert!(guard.validate_origin(None).is_err(), "missing origin fails closed");
 let policy = orion_facade::ToolPolicy::new(None::<String>, orion_facade::ToolAccess::ReadOnly, 4); assert!(policy.check(None, orion_facade::ToolCallKind::Write, 1).is_err(), "read-only tool blocks write");
}

#[test] fn mcp_origin_tool_policy_and_notifications() {
 let guard = orion_facade::McpOriginGuard::new(["https://app.example"]).with_max_batch_size(2); assert!(guard.validate_request(Some("app.example"), Some("https://app.example"), None, None, 2).is_ok(), "request accepted");
 assert!(guard.validate_request(None, Some("https://app.example"), None, None, 3).is_err(), "batch size capped"); let ro = orion_facade::ToolPolicy::new(Some("admin"), orion_facade::ToolAccess::ReadOnly, 10);
 assert!(ro.check(Some("viewer"), orion_facade::ToolCallKind::Read, 1).is_err(), "role enforced"); assert!(ro.check(Some("admin"), orion_facade::ToolCallKind::Write, 11).is_err(), "payload cap enforced");
 assert!(orion_facade::is_jsonrpc_notification(None), "absent id is notification");
}
