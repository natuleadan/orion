//! Streaming transports: WebSocket/SSE framing, fanout, compression, and pub/sub.

use orion_contracts::{DomainError, ErrorKind, BoxFuture};
use orion_harness::TestHarness; use orion_mux::{ProtocolMux, StreamProtocolAdapter, StreamResponse}; use orion_server::WssGateway;
use orion_transport_wss::{WssClient, WssFrame, WssFrameCodec, WssOpcode, WssRole, HandshakePolicy, RoomHub, WssError, compute_accept_key, parse_h1_upgrade_request, parse_h2_connect_request, fuzz_parse_wss};
use orion_transport_rest::SseEvent;
use std::future::Future;
use std::sync::{Arc, Mutex};
use orion_transport_rest::pipeline::compression::{CompressionInput, compression_allowed, vary_accept_encoding};

fn compression_input<'a>(p: &'a str, s: u16, n: usize, a: &'a str) -> CompressionInput<'a> {
    CompressionInput { status: s, body_len: n, threshold: 8, path: p, content_type: "application/json", accept: a }
}

fn block_on<F: Future>(f: F) -> F::Output { tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime").block_on(f) }

#[derive(Debug)] struct MagicStream;

impl StreamProtocolAdapter for MagicStream {
 fn name(&self) -> &'static str { "magic" }
 fn sniff(&self, p: &[u8]) -> orion_mux::SniffDecision { if p.starts_with(b"MAGIC") { orion_mux::SniffDecision::Matched } else if b"MAGIC".starts_with(p) { orion_mux::SniffDecision::NeedMore } else { orion_mux::SniffDecision::NoMatch } }
 fn handle_stream(&self, _: &[u8]) -> Option<Result<StreamResponse, DomainError>> { Some(Ok(StreamResponse { adapter: "magic", consumed: 5, payload: b"ok".to_vec() })) }
}

#[test]
fn wss_client_ping_pong_and_close() {
    let mut client = WssClient::new(4_096, 10, 100, 3); assert_eq!(client.next_reconnect_delay_ms(), Some(10), "first reconnect delay");
    let server = WssFrameCodec::new(WssRole::Server, 4_096);
    let ping = server.encode(&WssFrame { fin: true, opcode: WssOpcode::Ping, payload: b"hb".to_vec() }, None);
    let reply = client.answer_ping(&ping, [1, 2, 3, 4]).expect("pong"); let (frame, _) = server.decode(&reply).expect("decode pong");
    assert_eq!(frame.opcode, WssOpcode::Pong, "ping answered with pong"); assert_eq!(frame.payload, b"hb", "pong echoes payload");
    let close = client.encode_close_going_away([1, 2, 3, 4]); let (frame, _) = server.decode(&close).expect("decode close");
    assert_eq!(frame.opcode, WssOpcode::Close, "going-away is close"); assert!(frame.payload.starts_with(&1001_u16.to_be_bytes()), "going-away code");
}

#[test]
fn wss_masked_frames_and_accept_key() {
    assert_eq!(compute_accept_key("dGhlIHNhbXBsZSBub25jZQ=="), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    let server = WssFrameCodec::new(WssRole::Server, 4_096); let client = WssFrameCodec::new(WssRole::Client, 4_096);
    let frame = WssFrame { fin: true, opcode: WssOpcode::Binary, payload: b"orion-wss".to_vec() };
    let wire = client.encode(&frame, Some([0x12, 0x34, 0x56, 0x78]));
    let (decoded, used) = server.decode(&wire).expect("masked");
    assert_eq!((&decoded.payload[..], used), (&b"orion-wss"[..], wire.len()));
    assert_eq!(server.decode(&client.encode(&frame, None)), Err(WssError::ProtocolError)); }

#[test]
fn wss_handshake_origin_is_fail_closed() {
    let mut policy = HandshakePolicy::new(["https://app.example.test"]);
    policy.supported_subprotocols.push(String::from("orion.v1"));
    let valid = "GET /ws HTTP/1.1\r\nHost: api.example.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nOrigin: https://app.example.test\r\nSec-WebSocket-Protocol: chat, orion.v1\r\n\r\n";
    let response = parse_h1_upgrade_request(valid, &policy).expect("101");
    assert_eq!(response.accept_key, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="); assert_eq!(response.subprotocol.as_deref(), Some("orion.v1"));
    let missing = "GET /ws HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
    assert_eq!(parse_h1_upgrade_request(missing, &policy), Err(WssError::ProtocolError));
    let h2 = parse_h2_connect_request("CONNECT", "websocket", Some("https://app.example.test"), Some("orion.v1"), &policy).expect("rfc8441");
    assert_eq!(h2.status, 200); }

#[test]
fn keepalive_backoff_and_room_fanout() {
    let mut hub = RoomHub::new(); hub.join("telemetry", "c1"); hub.join("telemetry", "c2");
    assert_eq!(hub.broadcast("telemetry", b"tick").len(), 2); assert_eq!(hub.drain_client("c1"), vec![b"tick".to_vec()]);
    let mut client = WssClient::new(4_096, 50, 400, 3);
    assert_eq!(client.next_reconnect_delay_ms(), Some(50)); assert_ne!(client.encode_text("ping", [1, 2, 3, 4]), Vec::new()); }

#[test]
fn job_lanes_and_sse_fanout_are_isolated() {
    use orion_contracts::Priority;
    use orion_runtime::{JobLane, JobQueue, TwoLaneQueue};
    let mut q = JobQueue::default(); q.enqueue("std", JobLane::Standard, None, 100).expect("std"); q.enqueue("vip", JobLane::Vip, None, 100).expect("vip");
    assert_eq!(q.pop_next(101).expect("vip first").id, "vip");
    let mut lanes = TwoLaneQueue::new(2); lanes.push(Priority::Normal, "n1").expect("n1"); lanes.push(Priority::Emergency, "e1").expect("e1");
    assert_eq!(lanes.pop(), Some("e1"));
    let events = TestHarness::new().request_sse("/jobs", None, |p, last| vec![format!("{p}:{}", last.unwrap_or("none"))]).expect("sse");
    assert_eq!(events, vec![String::from("/jobs:none")]);
}

#[test] fn compression_skips_binary_small_conditional_and_event_streams() {
    assert!(compression_allowed(&compression_input("/data", 200, 512, "")), "large 200 compressed"); assert!(!compression_allowed(&compression_input("/data", 204, 512, "")), "204 has no body");
    assert!(!compression_allowed(&compression_input("/data", 304, 512, "")), "304 has no body"); assert!(!compression_allowed(&compression_input("/data", 200, 4, "")), "small body skipped");
    assert!(!compression_allowed(&compression_input("/a.png", 200, 512, "")) && !compression_allowed(&compression_input("/a.mp4", 200, 512, "")) && !compression_allowed(&compression_input("/a.zip", 200, 512, "")), "binary skipped");
    assert!(!compression_allowed(&compression_input("/events", 200, 512, "text/event-stream")), "SSE skipped"); let mut stream = compression_input("/events", 200, 512, ""); stream.content_type = "text/event-stream";
    assert!(!compression_allowed(&stream), "SSE content type skipped"); assert!(vary_accept_encoding(&compression_input("/events", 200, 4, "text/event-stream")), "SSE varies");
    assert!(!vary_accept_encoding(&compression_input("/a.png", 200, 512, "")), "binary does not vary"); }

#[test] fn drain_all_emits_going_away() {
 let hub = Arc::new(Mutex::new(RoomHub::new())); hub.lock().expect("hub").bind_session("c1", "u1", 10); let gw = WssGateway::new(HandshakePolicy::default(), Arc::clone(&hub)); gw.shutdown_drain(); let out = gw.outbox_snapshot();
 assert!(out[0].0 == "c1" && out[0].1.starts_with(&[0x88, 0x0C, 0x03, 0xE9]), "1001 Going Away frame queued"); let mut mux = ProtocolMux::new(); mux.register_stream(Box::new(MagicStream)); block_on(mux.drain_all(10));
 assert_eq!(mux.route_stream(b"MAGIC"), Some("magic"), "drain keeps adapters registered");
}

#[test] fn pubsub_publish_and_broadcast_count() {
 #[derive(Debug)] struct Rec(Mutex<Vec<String>>);
 impl orion_contracts::PubSubPort for Rec { fn publish<'a>(&'a self, topic: &'a str, _: &'a [u8]) -> BoxFuture<'a, Result<(), DomainError>> { self.0.lock().expect("rec").push(String::from(topic)); Box::pin(async { Ok(()) }) } }
 let rec = Rec(Mutex::new(Vec::new())); let mut hub = RoomHub::new(); hub.join("room", "c1"); assert_eq!(block_on(hub.broadcast_distributed("room", b"hi", &rec)).expect("publish").len(), 1, "one local recipient");
 assert_eq!(rec.0.lock().expect("rec").as_slice(), &[String::from("room")], "pubsub observed publish");
}

#[test] fn wss_close_codes_and_error_mapping() {
 let client = WssFrameCodec::new(WssRole::Client, 125); for code in [1004_u16, 1005, 1006, 1015] { let hi = u8::try_from(code >> 8).expect("high byte"); let lo = u8::try_from(code & 0xff).expect("low byte");
 assert_eq!(client.decode(&[0x88, 0x02, hi, lo]).expect_err("forbidden"), WssError::ProtocolError, "reserved close code {code} rejected"); }
 assert_eq!(client.decode(&[0x88, 0x03, 0x03, 0xEF, 0xff]).expect_err("utf8"), WssError::InvalidPayloadData, "1007 reason must be utf8");
 assert_eq!(WssFrameCodec::new(WssRole::Server, 125).decode(&[0x81, 0x01, 0x61]).expect_err("unmasked"), WssError::ProtocolError, "1002 unmasked client frame");
}

#[test] fn h2_connect_request_negotiates_and_fails_closed() {
 let mut policy = HandshakePolicy::new(["https://app.example"]); policy.supported_subprotocols.push(String::from("chat"));
 let ok = parse_h2_connect_request("CONNECT", "websocket", Some("https://app.example"), Some("chat"), &policy).expect("connect"); assert_eq!((ok.status, ok.subprotocol.as_deref()), (200, Some("chat")), "rfc8441 response negotiated");
 assert!(parse_h2_connect_request("POST", "websocket", Some("https://app.example"), None, &policy).is_err(), "wrong method rejected");
 assert!(parse_h2_connect_request("CONNECT", "websocket", Some("https://evil.example"), None, &policy).is_err(), "origin fail-closed");
}

#[test] fn revoke_subject_emits_close_frames() {
 let mut hub = RoomHub::new(); hub.join("r", "c1"); hub.bind_session("c1", "u1", 10); let cut = hub.revoke_subject("u1", 20); assert_eq!(cut.len(), 1, "stale session evicted");
 assert!(cut[0].1.starts_with(&[0x88, 0x11, 0x03, 0xF0]), "1008 close frame emitted");
}

#[test] fn sse_event_encode_and_authorized_post() {
 let frame = SseEvent::data("line").with_id("7").with_event("tick").with_retry(500).encode();
 assert!(frame.contains("id: 7\n") && frame.contains("event: tick\n") && frame.contains("retry: 500\n") && frame.ends_with("data: line\n\n"), "sse frame fields");
 let body = br#"{"a":1}"#; assert!(orion_transport_rest::parse_post_sse_authorized(body, "application/json", Some("7"), 64, || Ok(())).is_ok(), "authorized parse");
 assert!(orion_transport_rest::parse_post_sse_authorized(body, "application/json", None, 64, || Err(DomainError::new(ErrorKind::Forbidden, "DENY", "no"))).is_err(), "authorization first");
}

#[test] fn wss_fuzz_and_frame_roundtrip() {
 fuzz_parse_wss(&[0xff, 0x00, 0x81, 0x80]); let codec = WssFrameCodec::new(WssRole::Client, 64); let frame = WssFrame { fin: true, opcode: WssOpcode::Text, payload: b"ok".to_vec() }; let wire = codec.encode(&frame, None);
 assert_eq!(codec.decode(&wire).expect("decode").0, frame, "frame roundtrip");
}
