//! Model Context Protocol adapter behavior: schema validation, JSON-RPC codes, and origin policy.

use std::collections::BTreeMap;
use orion_codec::json::{JsonValue, to_json_string};
use orion_contracts::{FieldDescriptor, Presence, PrimitiveKind, ProjectionRole, SchemaDescriptor, SchemaNode, Sensitivity, UnknownFieldsPolicy};
use orion_adapters::mcp_adapter::schema::{ViolationKind, validate_arguments};
use orion_adapters::{EchoToolHandler, McpAdapter, McpOriginGuard, ToolAccess, ToolPolicy};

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
 assert_eq!(orion_adapters::JsonRpcErrorCode::ParseError as i32, -32_700, "parse error code");
 assert_eq!(orion_adapters::JsonRpcErrorCode::InvalidParams as i32, -32_602, "invalid params code"); let guard = orion_adapters::McpOriginGuard::new(["https://app.example"]);
 assert!(guard.validate_origin(Some("https://app.example")).is_ok(), "allowed origin"); assert!(guard.validate_origin(None).is_err(), "missing origin fails closed");
 let policy = orion_adapters::ToolPolicy::new(None::<String>, orion_adapters::ToolAccess::ReadOnly, 4).with_readonly_tool(); assert!(policy.check(None, orion_adapters::ToolCallKind::Write, 1).is_err(), "read-only tool blocks write");
}

#[test] fn mcp_origin_tool_policy_and_notifications() {
 let guard = orion_adapters::McpOriginGuard::new(["https://app.example"]).with_max_batch_size(2); assert!(guard.validate_request(Some("app.example"), Some("https://app.example"), None, None, 2).is_ok(), "request accepted");
 assert!(guard.validate_request(None, Some("https://app.example"), None, None, 3).is_err(), "batch size capped"); let ro = orion_adapters::ToolPolicy::new(Some("admin"), orion_adapters::ToolAccess::ReadOnly, 10).with_readonly_tool();
 assert!(ro.check(Some("viewer"), orion_adapters::ToolCallKind::Read, 1).is_err(), "role enforced"); assert!(ro.check(Some("admin"), orion_adapters::ToolCallKind::Write, 11).is_err(), "payload cap enforced");
 assert!(orion_adapters::is_jsonrpc_notification(None), "absent id is notification");
}

#[test]
fn mcp_tools_list_emits_json_schema_and_sessions_enforce_ttl_batch_and_delete() {
    use std::time::Duration;
    use orion_codec::json::parse_json;
    use orion_mux::HttpProtocolAdapter;

    let managed = McpAdapter::new(McpOriginGuard::new(["https://app.example.com"]))
        .with_tool("echo", ToolPolicy::new(None::<&str>, ToolAccess::ReadWrite, 4_096))
        .with_schema("echo", &ID_SCHEMA)
        .with_handler(Box::new(EchoToolHandler))
        .with_session_ttl(Duration::from_millis(80))
        .with_session_required();
    let hdrs = BTreeMap::from([(String::from("origin"), String::from("https://app.example.com"))]);
    let init_req = br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
    let init_a = managed.handle(init_req, &hdrs).expect("init a");
    let init_b = managed.handle(init_req, &hdrs).expect("init b");
    let sid_a = init_a.session_id.expect("sid a");
    let sid_b = init_b.session_id.expect("sid b");
    assert_ne!(sid_a, sid_b, "sessions must be unguessable / non-colliding");
    assert!(sid_a.len() > "mcp-session-".len() + 16);

    let err_missing = managed
        .handle(br#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#, &hdrs)
        .expect_err("missing session");
    assert_eq!(err_missing.code(), "MCP_SESSION_MISSING");

    let mut authed = hdrs.clone();
    authed.insert(String::from("mcp-session-id"), sid_a);
    let listed = managed
        .handle(br#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#, &authed)
        .expect("tools/list with valid session");
    let parsed = parse_json(std::str::from_utf8(&listed.body).expect("utf8")).expect("json");
    let JsonValue::Object(root) = parsed else { panic!("root object") };
    let JsonValue::Object(res) = root.get("result").expect("result") else { panic!("result obj") };
    let JsonValue::Array(tools) = res.get("tools").expect("tools") else { panic!("tools array") };
    let echo_entry = tools
        .iter()
        .find_map(|item| match item {
            JsonValue::Object(map) if map.get("name") == Some(&JsonValue::String(String::from("echo"))) => Some(map),
            _ => None,
        })
        .expect("echo tool present");
    let JsonValue::Object(schema_obj) = echo_entry.get("inputSchema").expect("inputSchema") else {
        panic!("schema object");
    };
    assert_eq!(schema_obj.get("type"), Some(&JsonValue::String(String::from("object"))));
    let JsonValue::Object(props) = schema_obj.get("properties").expect("properties") else {
        panic!("props object");
    };
    assert!(props.contains_key("id"));

    let mut bad_batch = hdrs.clone();
    bad_batch.insert(String::from("mcp-session-id"), String::from("mcp-session-deadbeef"));
    let err_batch = managed
        .handle(br#"[{"jsonrpc":"2.0","id":1,"method":"tools/list"}]"#, &bad_batch)
        .expect_err("batch with invalid session rejected");
    assert_eq!(err_batch.code(), "MCP_SESSION_INVALID");

    let del = managed
        .handle_http("DELETE", "/mcp", &[], &authed, None)
        .expect("handled")
        .expect("ok");
    assert_eq!(del.status, 204);
    let after_revoke = managed
        .handle(br#"{"jsonrpc":"2.0","id":4,"method":"tools/list"}"#, &authed)
        .expect_err("revoked session rejected");
    assert_eq!(after_revoke.code(), "MCP_SESSION_INVALID");

    let mut exp_hdr = hdrs;
    exp_hdr.insert(String::from("mcp-session-id"), sid_b);
    std::thread::sleep(Duration::from_millis(100));
    let expired = managed
        .handle(br#"{"jsonrpc":"2.0","id":5,"method":"tools/list"}"#, &exp_hdr)
        .expect_err("expired session rejected");
    assert_eq!(expired.code(), "MCP_SESSION_INVALID");
}

#[test]
fn empty_batch_is_a_single_invalid_request() {
    let adapter = McpAdapter::new(McpOriginGuard::new(["https://app.example.com"]));
    let headers = BTreeMap::from([(String::from("origin"), String::from("https://app.example.com"))]);
    let result = adapter.handle(b"[]", &headers).expect("empty batch handled");
    let text = String::from_utf8(result.body).expect("response utf8");
    assert!(text.contains("-32600"), "empty batch must be invalid request: {text}");
    assert!(result.session_id.is_none(), "empty batch issues no session");
}

#[test]
fn structured_id_is_an_invalid_request_with_null_response_id() {
    let adapter = McpAdapter::new(McpOriginGuard::new(["https://app.example.com"]));
    let headers = BTreeMap::from([(String::from("origin"), String::from("https://app.example.com"))]);
    let result = adapter
        .handle(br#"{"jsonrpc":"2.0","id":{"x":1},"method":"tools/list"}"#, &headers)
        .expect("structured id handled");
    let text = String::from_utf8(result.body).expect("response utf8");
    assert!(text.contains("-32600"), "object id must be invalid request: {text}");
    assert!(text.contains("\"id\":null"), "invalid id answers with null id: {text}");
}

#[test]
fn failed_initialize_issues_no_session() {
    let adapter = McpAdapter::new(McpOriginGuard::new(["https://app.example.com"]));
    let headers = BTreeMap::from([(String::from("origin"), String::from("https://app.example.com"))]);
    let result = adapter
        .handle(br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{},"bogus":1}"#, &headers)
        .expect("failed initialize handled");
    assert!(result.session_id.is_none(), "rejected initialize must not issue a session");
    let text = String::from_utf8(result.body).expect("response utf8");
    assert!(text.contains("-32602"), "unknown field is invalid params: {text}");
}

#[test]
fn panicking_tool_handler_returns_internal_error() {
    let adapter = McpAdapter::new(McpOriginGuard::new(["https://app.example.com"]))
        .with_tool_fn("boom", ToolPolicy::new(None::<String>, ToolAccess::ReadWrite, 4_096), |_args| panic!("boom"));
    let headers = BTreeMap::from([(String::from("origin"), String::from("https://app.example.com"))]);
    let result = adapter
        .handle(br#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"boom","arguments":{}}}"#, &headers)
        .expect("panic contained");
    let text = String::from_utf8(result.body).expect("response utf8");
    assert!(text.contains("-32603"), "panic maps to internal error: {text}");
}

#[test]
fn revoke_session_prunes_queued_notifications() {
    let adapter = McpAdapter::new(McpOriginGuard::new(["https://app.example.com"]));
    adapter.queue_notification("session-1", "{\"jsonrpc\":\"2.0\"}").expect("queued");
    assert_eq!(adapter.pending_notifications("session-1"), 1);
    adapter.revoke_session("session-1");
    assert_eq!(adapter.pending_notifications("session-1"), 0, "revoke must drop the queue");
}
