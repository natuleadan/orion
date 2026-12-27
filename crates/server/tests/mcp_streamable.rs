//! Streamable MCP transport: GET SSE drain over the session-guarded adapter.

#![allow(missing_docs, reason = "integration test")]

use std::collections::BTreeMap;

use orion_adapters::{EchoToolHandler, McpAdapter, McpOriginGuard, ToolAccess, ToolPolicy}; use orion_mux::{HttpProtocolAdapter, MatchPriority};

fn adapter() -> McpAdapter {
    McpAdapter::new(McpOriginGuard::new(["https://app.example.com"]))
        .with_tool("echo", ToolPolicy::new(None::<&str>, ToolAccess::ReadWrite, 4_096))
        .with_handler(Box::new(EchoToolHandler))
        .with_session_required()
        .with_notification_capacity(2)
}

fn headers(session: Option<&str>) -> BTreeMap<String, String> {
    let mut map = BTreeMap::from([(String::from("origin"), String::from("https://app.example.com"))]);
    if let Some(session) = session {
        map.insert(String::from("mcp-session-id"), String::from(session));
    }
    map
}

#[test]
fn get_stream_drains_notifications_only_for_valid_sessions() {
    let adapter = adapter();
    assert_eq!(adapter.matches_http("GET", "/mcp", None), MatchPriority::Dedicated);
    assert!(adapter.routes_metadata().contains(&("GET", "/mcp")));

    let init = adapter
        .handle_http(
            "POST",
            "/mcp",
            br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
            &headers(None),
            None,
        )
        .expect("post matches")
        .expect("initialize succeeds");
    let session = init.headers.get("mcp-session-id").expect("session issued").clone();
    assert!(adapter.has_valid_session(&session));

    assert_eq!(
        adapter.queue_notification(&session, "not json").expect_err("invalid notification").code(),
        "MCP_NOTIFICATION_INVALID"
    );
    adapter
        .queue_notification(&session, r#"{"jsonrpc":"2.0","method":"notifications/progress","params":{"n":1}}"#)
        .expect("queue first");
    adapter
        .queue_notification(&session, r#"{"jsonrpc":"2.0","method":"notifications/progress","params":{"n":2}}"#)
        .expect("queue second");
    adapter
        .queue_notification(&session, r#"{"jsonrpc":"2.0","method":"notifications/progress","params":{"n":3}}"#)
        .expect("queue third saturates");
    assert_eq!(adapter.pending_notifications(&session), 2, "oldest dropped at capacity");

    let missing = adapter
        .handle_http("GET", "/mcp", &[], &headers(None), None)
        .expect("get matches")
        .expect_err("session required");
    assert_eq!(missing.code(), "MCP_SESSION_MISSING");

    let bogus = adapter
        .handle_http("GET", "/mcp", &[], &headers(Some("bogus-session")), None)
        .expect("get matches")
        .expect_err("bogus session rejected");
    assert_eq!(bogus.code(), "MCP_SESSION_INVALID");

    let other_init = adapter
        .handle_http(
            "POST",
            "/mcp",
            br#"{"jsonrpc":"2.0","id":2,"method":"initialize","params":{}}"#,
            &headers(None),
            None,
        )
        .expect("post matches")
        .expect("second initialize succeeds");
    let other_session = other_init.headers.get("mcp-session-id").expect("second session issued").clone();
    assert_ne!(other_session, session);
    let other_stream = adapter
        .handle_http("GET", "/mcp", &[], &headers(Some(&other_session)), None)
        .expect("get matches")
        .expect("other session stream opens");
    assert!(other_stream.body.is_empty(), "sessions never drain each other's notifications");
    assert_eq!(adapter.pending_notifications(&session), 2, "owner queue untouched by other session");

    let stream = adapter
        .handle_http("GET", "/mcp", &[], &headers(Some(&session)), None)
        .expect("get matches")
        .expect("stream opens for valid session");
    assert_eq!(stream.status, 200);
    assert_eq!(stream.headers.get("content-type").map(String::as_str), Some("text/event-stream"));
    let body = String::from_utf8(stream.body).expect("utf8 stream");
    assert!(body.contains("event: message\ndata: {\"jsonrpc\":\"2.0\""), "framed event: {body}");
    assert!(body.contains("\"n\":3"), "newest notification kept: {body}");
    assert!(!body.contains("\"n\":1"), "oldest notification dropped: {body}");
    assert_eq!(adapter.pending_notifications(&session), 0, "stream drained the queue");
}
