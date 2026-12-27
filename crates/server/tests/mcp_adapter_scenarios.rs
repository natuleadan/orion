//! Behavioral scenarios for the real MCP JSON-RPC adapter.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use orion_codec::json::{JsonValue, parse_json};
use orion_contracts::{
    BoxFuture, CallContext, DomainError, ErrorKind, OperationCall, OperationInvoker, OperationOutput,
    UnknownFieldsPolicy,
};
use orion_adapters::{EchoToolHandler, McpAdapter, McpOriginGuard, ToolAccess, ToolPolicy}; use orion_mux::ProtocolMux; use orion_server::{AppBuilder, BindAddress, StartMode};

struct WireInvoker;

impl OperationInvoker for WireInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            Ok(OperationOutput {
                status: 200,
                payload: call.payload,
                metadata: BTreeMap::new(),
            })
        })
    }
}

fn adapter() -> McpAdapter {
    McpAdapter::new(McpOriginGuard::new(["https://app.example.com"]))
        .with_tool(
            "echo",
            ToolPolicy::new(None::<&str>, ToolAccess::ReadWrite, 4_096),
        )
        .with_tool(
            "list",
            ToolPolicy::new(None::<&str>, ToolAccess::ReadOnly, 4_096).with_readonly_tool(),
        )
        .with_tool(
            "compute",
            ToolPolicy::new(None::<&str>, ToolAccess::ReadOnly, 4_096),
        )
        .with_handler(Box::new(EchoToolHandler))
}

fn headers() -> BTreeMap<String, String> {
    BTreeMap::from([(
        String::from("origin"),
        String::from("https://app.example.com"),
    )])
}

fn body(s: &str) -> Vec<u8> {
    s.as_bytes().to_vec()
}

fn rpc(body: &[u8], headers: &BTreeMap<String, String>) -> JsonValue {
    let result = adapter().handle(body, headers).expect("guard accepts");
    parse_json(std::str::from_utf8(&result.body).expect("utf-8")).expect("json response")
}

fn code(value: &JsonValue) -> i64 {
    match value {
        JsonValue::Object(obj) => match obj.get("error") {
            Some(JsonValue::Object(err)) => match err.get("code") {
                Some(JsonValue::Integer(n)) => *n,
                other => panic!("unexpected error code: {other:?}"),
            },
            other => panic!("no error object: {other:?}"),
        },
        other => panic!("unexpected response: {other:?}"),
    }
}

#[test]
fn initialize_returns_capabilities_and_session_header() {
    let mut hdrs = headers();
    hdrs.insert(String::from("host"), String::from("api.example.com"));
    let request = body(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
    );
    let result = adapter()
        .handle(&request, &hdrs)
        .expect("initialize accepted");
    let response = parse_json(std::str::from_utf8(&result.body).expect("utf-8")).expect("json");
    let JsonValue::Object(obj) = &response else {
        panic!("expected object");
    };
    let JsonValue::Object(result_obj) = obj.get("result").expect("result") else {
        panic!("expected result object");
    };
    assert_eq!(
        result_obj.get("protocolVersion"),
        Some(&JsonValue::String(String::from("2024-11-05")))
    );
    assert!(result.session_id.is_some_and(|id| id.starts_with("mcp-session-")));
}

#[test]
fn tools_list_exposes_registered_tools() {
    let response = rpc(
        &body(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#),
        &headers(),
    );
    let JsonValue::Object(obj) = &response else {
        panic!("expected object");
    };
    let JsonValue::Object(result_obj) = obj.get("result").expect("result") else {
        panic!("expected result object");
    };
    let JsonValue::Array(tools) = result_obj.get("tools").expect("tools array") else {
        panic!("expected tools array");
    };
    assert_eq!(tools.len(), 3);
    for entry in tools {
        let JsonValue::Object(map) = entry else {
            panic!("expected tool object");
        };
        assert!(map.contains_key("inputSchema"), "every tool must declare inputSchema");
    }
}

#[test]
fn tools_call_returns_text_content() {
    let response = rpc(
        &body(
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{"x":1}}}"#,
        ),
        &headers(),
    );
    let JsonValue::Object(obj) = &response else {
        panic!("expected object");
    };
    let JsonValue::Object(result) = obj.get("result").expect("result") else {
        panic!("expected result");
    };
    let JsonValue::Array(content) = result.get("content").expect("content") else {
        panic!("expected content array");
    };
    assert_eq!(content.len(), 1);
}

#[test]
fn notification_produces_empty_body() {
    let result = adapter()
        .handle(
            &body(r#"{"jsonrpc":"2.0","method":"tools/list"}"#),
            &headers(),
        )
        .expect("notification accepted");
    assert_eq!(result.body.len(), 0);
}

#[test]
fn malformed_json_returns_parse_error() {
    let response = rpc(&body("{not json"), &headers());
    assert_eq!(code(&response), -32_700);
}

#[test]
fn unknown_method_returns_method_not_found() {
    let response = rpc(
        &body(r#"{"jsonrpc":"2.0","id":4,"method":"nope"}"#),
        &headers(),
    );
    assert_eq!(code(&response), -32_601);
}

#[test]
fn unknown_tool_argument_field_returns_invalid_params() {
    let payload = r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"echo","arguments":{"x":1},"surprise":true}}"#;
    let response = rpc(&body(payload), &headers());
    assert_eq!(code(&response), -32_602);
}

#[test]
fn unknown_field_ignore_policy_accepts_extra_tool_argument() {
    let adapter = McpAdapter::new(McpOriginGuard::new(["https://app.example.com"]))
        .with_tool(
            "echo",
            ToolPolicy::new(None::<&str>, ToolAccess::ReadWrite, 4_096)
                .with_unknown_fields(UnknownFieldsPolicy::Ignore),
        )
        .with_handler(Box::new(EchoToolHandler));
    let payload = r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"echo","arguments":{"x":1},"surprise":true}}"#;
    let result = adapter.handle(&body(payload), &headers()).expect("guard accepts");
    let value = parse_json(std::str::from_utf8(&result.body).expect("utf-8")).expect("json response");
    let JsonValue::Object(fields) = value else {
        panic!("expected object");
    };
    assert!(fields.contains_key("result"));
}

#[test]
fn unknown_field_returns_invalid_params() {
    let response = rpc(
        &body(r#"{"jsonrpc":"2.0","id":6,"method":"tools/list","surprise":true}"#),
        &headers(),
    );
    assert_eq!(code(&response), -32_602);
}

#[test]
fn wrong_version_returns_invalid_request() {
    let response = rpc(
        &body(r#"{"jsonrpc":"1.0","id":5,"method":"tools/list"}"#),
        &headers(),
    );
    assert_eq!(code(&response), -32_600);
}

#[test]
fn missing_origin_is_rejected_by_guard() {
    let err = adapter()
        .handle(&body(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#), &BTreeMap::new())
        .expect_err("origin required");
    assert_eq!(err.kind(), ErrorKind::Forbidden);
    assert_eq!(err.code(), "MCP_ORIGIN_MISSING");
}

#[test]
fn session_pinning_rejects_mismatch() {
    let mut hdrs = headers();
    hdrs.insert(String::from("mcp-session-id"), String::from("wrong"));
    let pinned = adapter().with_session("expected-session");
    let err = pinned
        .handle(
            &body(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#),
            &hdrs,
        )
        .expect_err("session mismatch");
    assert_eq!(err.kind(), ErrorKind::Forbidden);
}

#[test]
fn batch_over_limit_is_rejected_before_dispatch() {
    let messages: Vec<String> = (0..20)
        .map(|i| format!(r#"{{"jsonrpc":"2.0","id":{i},"method":"tools/list"}}"#))
        .collect();
    let payload = format!("[{}]", messages.join(","));
    let err = adapter()
        .handle(&body(&payload), &headers())
        .expect_err("batch limit");
    assert_eq!(err.kind(), ErrorKind::RateLimited);
}

#[test]
fn single_request_with_many_fields_is_not_batch_limited() {
    let fields: Vec<String> = (0..20).map(|i| format!("\"f{i}\":{i}")).collect();
    let payload = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{{{}}}}}",
        fields.join(",")
    );
    let response = rpc(&body(&payload), &headers());
    let JsonValue::Object(obj) = response else {
        panic!("expected object");
    };
    assert!(obj.contains_key("result"));
}

#[test]
fn batch_dispatches_each_message() {
    let payload = r#"[{"jsonrpc":"2.0","id":1,"method":"tools/list"},{"jsonrpc":"2.0","id":2,"method":"nope"}]"#;
    let response = rpc(&body(payload), &headers());
    let JsonValue::Array(items) = response else {
        panic!("expected array");
    };
    assert_eq!(items.len(), 2);
}

#[test]
fn duplicate_json_keys_are_parse_errors() {
    let response = rpc(
        &body(r#"{"jsonrpc":"2.0","jsonrpc":"2.0","id":1,"method":"tools/list"}"#),
        &headers(),
    );
    assert_eq!(code(&response), -32_700);
}

#[test]
fn mux_dispatches_mcp_http_request() {
    let mut mux = ProtocolMux::new();
    mux.register_http(Box::new(adapter()));
    let response = mux
        .dispatch_http(
            "POST",
            "/mcp",
            &body(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#),
            &headers(),
        )
        .expect("adapter selected")
        .expect("dispatch succeeds");
    assert_eq!(response.status, 200);
    assert_eq!(
        response.headers.get("content-type").map(String::as_str),
        Some("application/json")
    );
}

#[test]
fn mux_exposes_route_metadata_and_invoker_aware_dispatch() {
    use orion_contracts::{BoxFuture, CallContext, OperationCall, OperationInvoker, OperationOutput};

    #[derive(Debug)]
    struct StubInvoker;

    impl OperationInvoker for StubInvoker {
        fn invoke<'a>(
            &'a self,
            _ctx: &'a CallContext,
            _call: OperationCall,
        ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
            Box::pin(async { Ok(OperationOutput { status: 200, payload: Vec::new(), metadata: BTreeMap::new() }) })
        }
    }

    let mut mux = ProtocolMux::new();
    mux.register_http(Box::new(adapter()));
    assert!(mux.routes_metadata().contains(&("POST", "/mcp")));
    let invoker = StubInvoker;
    let response = mux
        .dispatch_http_with(
            "POST",
            "/mcp",
            &body(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#),
            &headers(),
            &invoker,
        )
        .expect("selected")
        .expect("dispatched");
    assert_eq!(response.status, 200);
}

#[test]
fn mux_ignores_non_mcp_requests() {
    let mut mux = ProtocolMux::new();
    mux.register_http(Box::new(adapter()));
    let response = mux.dispatch_http("GET", "/health", &[], &headers());
    assert!(response.is_none());
}

#[test]
fn tool_policy_denies_read_only_write() {
    let response = rpc(
        &body(
            r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"compute","arguments":{}}}"#,
        ),
        &headers(),
    );
    assert_eq!(code(&response), -32_602);
}

#[test]
fn guard_error_type_is_domain_error() {
    let err: DomainError = adapter()
        .handle(
            &body(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#),
            &BTreeMap::new(),
        )
        .expect_err("guard rejects");
    assert_ne!(err.message(), "");
}

fn post(addr: SocketAddr, target: &str, origin: Option<&str>, payload: &str) -> String {
    let mut request = format!(
        "POST {target} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        payload.len()
    );
    if let Some(origin) = origin {
        request.push_str("Origin: ");
        request.push_str(origin);
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    request.push_str(payload);
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("timeout");
    stream.write_all(request.as_bytes()).expect("write");
    let mut response = Vec::new();
    stream.read_to_end(&mut response).expect("read");
    String::from_utf8(response).expect("utf-8")
}

#[test]
fn builder_wires_mcp_regardless_of_call_order() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let _guard = rt.enter();
    let listener = TcpListener::bind("127.0.0.1:0").expect("ephemeral bind");
    let addr = listener.local_addr().expect("local addr");
    drop(listener);

    for mcp_first in [true, false] {
        let mut builder = AppBuilder::new()
            .with_mode(StartMode::Serve)
            .with_bind(BindAddress::Tcp(addr))
            .with_invoker(Arc::new(WireInvoker));
        if mcp_first {
            builder = builder.with_mcp(adapter());
        }
        let mux = ProtocolMux::new();
        builder = builder.with_mux(mux);
        if !mcp_first {
            builder = builder.with_mcp(adapter());
        }
        let app = builder.build().expect("built");
        let token = app.cancellation();
        let task = tokio::spawn(async move { app.run().await });

        rt.block_on(async {
            tokio::time::sleep(Duration::from_millis(60)).await;
            let allowed = tokio::task::spawn_blocking(move || {
                post(
                    addr,
                    "/v2/mcp",
                    Some("https://app.example.com"),
                    r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
                )
            })
            .await
            .expect("join");
            assert!(allowed.starts_with("HTTP/1.1 200 OK"), "{allowed}");
            assert!(
                allowed.contains("\"result\"") || allowed.contains("\"tools\""),
                "MCP adapter must answer the request: {allowed}"
            );

            let denied = tokio::task::spawn_blocking(move || {
                post(
                    addr,
                    "/mcp",
                    Some("https://evil.test"),
                    r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
                )
            })
            .await
            .expect("join");
            assert!(denied.starts_with("HTTP/1.1 403 Forbidden"), "{denied}");
            assert!(denied.contains("MCP_ORIGIN_FORBIDDEN"), "{denied}");

            let missing = tokio::task::spawn_blocking(move || {
                post(
                    addr,
                    "/mcp",
                    None,
                    r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
                )
            })
            .await
            .expect("join");
            assert!(missing.starts_with("HTTP/1.1 403 Forbidden"), "{missing}");
            assert!(missing.contains("MCP_ORIGIN_MISSING"), "{missing}");

            let invalid = tokio::task::spawn_blocking(move || {
                post(
                    addr,
                    "/mcp",
                    Some("https://app.example.com"),
                    r#"{"jsonrpc":"1.0","id":1,"method":"tools/list"}"#,
                )
            })
            .await
            .expect("join");
            assert!(invalid.starts_with("HTTP/1.1 200 OK"), "{invalid}");
            assert!(invalid.contains("-32600"), "{invalid}");

        });
        rt.block_on(async move {
            token.cancel();
            task.await.expect("join").expect("run");
        });
    }
}
