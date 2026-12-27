#![cfg(all(feature = "resilience", feature = "rest-formats", feature = "wss"))]
#![allow(missing_docs, reason = "integration test")]

use std::collections::BTreeMap;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};

use orion_mux::HttpRequest; use orion_server::{SseHub, SseHubConfig, WssGateway};
use orion_transport_rest::sse::{ReplayError, SseEvent, SseReplayGuard};
use orion_transport_wss::{HandshakePolicy, RoomHub};

#[test]
fn sse_encoding_neutralizes_crlf_and_replay_guard_isolates_tenants_and_windows() {
    let encoded = SseEvent::data("hello\r\nevent: injected")
        .with_event("msg\r\ndata: evil")
        .with_id("id\nretry: 1")
        .encode();
    assert!(!encoded.contains("\r\nevent: injected"));
    assert!(!encoded.contains("\r\ndata: evil"));
    assert!(!encoded.contains("\nretry: 1"));

    let mut guard = SseReplayGuard::new("tenant-a", NonZeroUsize::new(2).expect("nonzero"));
    guard.record(1);
    guard.record(2);
    guard.record(3);

    assert_eq!(guard.validate(Some("tenant-a:2")), Ok(2));
    assert_eq!(
        guard.validate(Some("tenant-b:2")),
        Err(ReplayError::WrongTenant)
    );
    assert_eq!(
        guard.validate(Some("tenant-a:1")),
        Err(ReplayError::OutsideWindow)
    );

    let hub = SseHub::new(SseHubConfig::default().with_replay_capacity(4));
    hub.register_channel("/events/orders", "tenant-a");
    assert!(hub.has_channel("/events/orders"));
    assert_eq!(hub.publish("/events/orders", SseEvent::data("created")).expect("pub"), 1);
    assert!(hub.publish("/events/missing", SseEvent::data("x")).is_err());
}

#[test]
fn wss_upgrade_enforces_origin_fail_closed_and_rfc8441_h2_protocol() {
    let gw = WssGateway::new(
        HandshakePolicy::new(["https://app.example.com"]),
        Arc::new(Mutex::new(RoomHub::new())),
    );
    let missing_origin = HttpRequest {
        method: String::from("GET"),
        path: String::from("/ws"),
        headers: BTreeMap::from([
            (String::from("upgrade"), String::from("websocket")),
            (String::from("connection"), String::from("Upgrade")),
            (
                String::from("sec-websocket-key"),
                String::from("dGhlIHNhbXBsZSBub25jZQ=="),
            ),
            (String::from("sec-websocket-version"), String::from("13")),
        ]),
        body: Vec::new(),
        is_http2: false,
    };
    assert!(gw.dispatch_upgrade(&missing_origin, 1_000).expect("upgrade attempt").is_err());

    let valid_h1 = HttpRequest {
        method: String::from("GET"),
        path: String::from("/ws"),
        headers: BTreeMap::from([
            (String::from("origin"), String::from("https://app.example.com")),
            (String::from("upgrade"), String::from("websocket")),
            (String::from("connection"), String::from("Upgrade")),
            (
                String::from("sec-websocket-key"),
                String::from("dGhlIHNhbXBsZSBub25jZQ=="),
            ),
            (String::from("sec-websocket-version"), String::from("13")),
        ]),
        body: Vec::new(),
        is_http2: false,
    };
    let up = gw
        .dispatch_upgrade(&valid_h1, 1_000)
        .expect("h1 attempt")
        .expect("h1 upgrade");
    assert_eq!(up.status, 101);
    let head = String::from_utf8_lossy(&up.body).to_ascii_lowercase();
    assert!(head.contains("sec-websocket-accept:"));

    let h2_connect = HttpRequest {
        method: String::from("CONNECT"),
        path: String::from("/ws"),
        headers: BTreeMap::from([
            (String::from("origin"), String::from("https://app.example.com")),
            (String::from(":protocol"), String::from("websocket")),
        ]),
        body: Vec::new(),
        is_http2: true,
    };
    let h2_up = gw
        .dispatch_upgrade(&h2_connect, 1_000)
        .expect("h2 attempt")
        .expect("h2 upgrade");
    assert_eq!(h2_up.status, 200);
    let h2_head = String::from_utf8_lossy(&h2_up.body).to_ascii_lowercase();
    assert!(!h2_head.contains("sec-websocket-accept:"));
}
