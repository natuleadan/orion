//! Integration tests for MCP `resources/read` and `prompts/get` dispatch.

use std::collections::BTreeMap;

use orion_codec::json::JsonValue;
use orion_adapters::mcp::McpOriginGuard;
use orion_adapters::mcp_adapter::{McpAdapter, McpPrompt, McpResource};

#[test]
fn mcp_adapter_handles_resources_read_and_prompts_get() {
    let adapter = McpAdapter::new(McpOriginGuard::new(["http://localhost:3000"]))
        .with_resource_reader(
            McpResource {
                uri: String::from("orion://docs/readme"),
                name: String::from("readme"),
                mime_type: Some(String::from("text/markdown")),
            },
            |_uri| Ok(String::from("# Orion Guide")),
        )
        .with_prompt_renderer(
            McpPrompt {
                name: String::from("summarize"),
                description: String::from("Summarize an entity"),
            },
            |args| {
                let target = match args {
                    JsonValue::Object(o) => match o.get("topic") {
                        Some(JsonValue::String(s)) => s.as_str(),
                        _ => "default",
                    },
                    _ => "default",
                };
                Ok(format!("Summarize {target}"))
            },
        );

    let headers = BTreeMap::from([
        (String::from("origin"), String::from("http://localhost:3000")),
        (String::from("host"), String::from("localhost:3000")),
    ]);

    let res_out = adapter
        .handle(
            br#"{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"orion://docs/readme"}}"#,
            &headers,
        )
        .expect("resources/read ok");
    let res_text = String::from_utf8(res_out.body).expect("utf8");
    assert!(res_text.contains("\"contents\""), "{res_text}");
    assert!(res_text.contains("# Orion Guide"), "{res_text}");
    assert!(res_text.contains("text/markdown"), "{res_text}");

    let prompt_out = adapter
        .handle(
            br#"{"jsonrpc":"2.0","id":2,"method":"prompts/get","params":{"name":"summarize","arguments":{"topic":"orders"}}}"#,
            &headers,
        )
        .expect("prompts/get ok");
    let prompt_text = String::from_utf8(prompt_out.body).expect("utf8");
    assert!(prompt_text.contains("\"messages\""), "{prompt_text}");
    assert!(prompt_text.contains("Summarize orders"), "{prompt_text}");

    let missing_res = adapter
        .handle(
            br#"{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"orion://missing"}}"#,
            &headers,
        )
        .expect("jsonrpc error");
    let missing_text = String::from_utf8(missing_res.body).expect("utf8");
    assert!(missing_text.contains("\"error\""), "{missing_text}");

    let unknown_field = adapter
        .handle(
            br#"{"jsonrpc":"2.0","id":4,"method":"resources/read","params":{"uri":"orion://docs/readme","extra":1}}"#,
            &headers,
        )
        .expect("unknown field error");
    let unknown_text = String::from_utf8(unknown_field.body).expect("utf8");
    assert!(unknown_text.contains("-32602"), "unknown field returns InvalidParams: {unknown_text}");

    let failing_adapter = McpAdapter::new(McpOriginGuard::new(["http://localhost:3000"]))
        .with_resource_reader(
            McpResource {
                uri: String::from("orion://docs/fail"),
                name: String::from("fail"),
                mime_type: None,
            },
            |_uri| Err(orion_contracts::DomainError::new(orion_contracts::ErrorKind::Internal, "READ_ERR", "io error")),
        );
    let err_out = failing_adapter
        .handle(
            br#"{"jsonrpc":"2.0","id":5,"method":"resources/read","params":{"uri":"orion://docs/fail"}}"#,
            &headers,
        )
        .expect("internal error");
    let err_text = String::from_utf8(err_out.body).expect("utf8");
    assert!(err_text.contains("-32603"), "reader failure returns InternalError: {err_text}");
}
