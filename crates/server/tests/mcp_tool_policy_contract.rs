//! MCP tool policy call-kind and description contracts.

use std::collections::BTreeMap;

use orion_adapters::{EchoToolHandler, McpAdapter, McpOriginGuard, ToolAccess, ToolPolicy};
use orion_codec::json::{JsonValue, parse_json};

fn headers() -> BTreeMap<String, String> {
    BTreeMap::from([(
        String::from("origin"),
        String::from("https://app.example.com"),
    )])
}

fn body(text: &str) -> Vec<u8> {
    text.as_bytes().to_vec()
}

fn code(value: &JsonValue) -> i64 {
    let JsonValue::Object(obj) = value else { panic!("unexpected response: {value:?}") };
    let Some(JsonValue::Object(err)) = obj.get("error") else {
        panic!("no error object: {value:?}");
    };
    match err.get("code") {
        Some(JsonValue::Integer(n)) => *n,
        other => panic!("unexpected error code: {other:?}"),
    }
}

#[test]
fn explicit_call_kind_blocks_get_prefixed_mutator_in_read_only_tool() {
    let adapter = McpAdapter::new(McpOriginGuard::new(["https://app.example.com"]))
        .with_tool(
            "get_secret",
            ToolPolicy::new(None::<&str>, ToolAccess::ReadOnly, 4_096),
        )
        .with_handler(Box::new(EchoToolHandler));
    let response = adapter
        .handle(
            &body(
                r#"{"jsonrpc":"2.0","id":21,"method":"tools/call","params":{"name":"get_secret","arguments":{}}}"#,
            ),
            &headers(),
        )
        .expect("guard accepts");
    let value = parse_json(std::str::from_utf8(&response.body).expect("utf-8")).expect("json");
    assert_eq!(code(&value), -32_602, "default Write call kind is not inferred from the name");
}

#[test]
fn tools_list_emits_description_only_when_declared() {
    let adapter = McpAdapter::new(McpOriginGuard::new(["https://app.example.com"]))
        .with_tool(
            "described",
            ToolPolicy::new(None::<&str>, ToolAccess::ReadWrite, 4_096)
                .with_description("Reads orders"),
        )
        .with_tool(
            "plain",
            ToolPolicy::new(None::<&str>, ToolAccess::ReadWrite, 4_096),
        );
    let response = adapter
        .handle(&body(r#"{"jsonrpc":"2.0","id":22,"method":"tools/list"}"#), &headers())
        .expect("guard accepts");
    let value = parse_json(std::str::from_utf8(&response.body).expect("utf-8")).expect("json");
    let JsonValue::Object(root) = value else { panic!("object") };
    let JsonValue::Object(result) = root.get("result").expect("result") else { panic!("result") };
    let JsonValue::Array(tools) = result.get("tools").expect("tools") else { panic!("tools") };
    let mut seen_description = false;
    for tool in tools {
        let JsonValue::Object(fields) = tool else { panic!("tool object") };
        match fields.get("name") {
            Some(JsonValue::String(name)) if name == "described" => {
                assert_eq!(
                    fields.get("description"),
                    Some(&JsonValue::String(String::from("Reads orders")))
                );
                seen_description = true;
            }
            Some(JsonValue::String(name)) if name == "plain" => {
                assert!(!fields.contains_key("description"), "absent description not emitted");
            }
            other => panic!("unexpected tool {other:?}"),
        }
    }
    assert!(seen_description);
}
