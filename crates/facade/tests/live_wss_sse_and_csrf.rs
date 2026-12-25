//! Permanent integration tests for live WebSocket socket loops, `SseHub` streaming/replay,
//! and opt-in CSRF double-submit cookie issuance and rotation.

#![cfg(all(feature = "resilience", feature = "wss", feature = "rest-formats", feature = "auth"))]

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use orion_auth::{AuthRouter, CredentialSource};
use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, CorrelationId, DomainError, ErrorKind,
    OperationCall, OperationInvoker, OperationOutput, ProjectionRole, ReadConsistency,
    TenantScope, Uuid,
};
use orion_facade::{
    AppBuilder, BindAddress, CsrfCookieMode, Pipeline, PipelineRequest, SseHub, SseHubConfig,
    StartMode, WssGateway,
};
use orion_transport_rest::SseEvent;
use orion_transport_wss::{HandshakePolicy, RoomHub, WssFrame, WssFrameCodec, WssOpcode, WssRole};

#[derive(Debug)]
struct OkInvoker;

impl OperationInvoker for OkInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            Ok(OperationOutput {
                status: 200,
                payload: call.operation.into_bytes(),
                metadata: BTreeMap::new(),
            })
        })
    }
}

fn ephemeral_addr() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .expect("bind ephemeral")
        .local_addr()
        .expect("addr")
}

fn read_until_double_crlf(stream: &mut TcpStream) -> (String, Vec<u8>) {
    let mut raw = Vec::new();
    let mut byte = [0_u8; 1];
    loop {
        let n = stream.read(&mut byte).expect("read head byte");
        assert!(n > 0, "unexpected eof reading http head");
        raw.push(byte[0]);
        if raw.ends_with(b"\r\n\r\n") {
            return (String::from_utf8_lossy(&raw).into_owned(), Vec::new());
        }
    }
}

fn read_next_wss_frame(stream: &mut TcpStream, buf: &mut Vec<u8>, codec: &WssFrameCodec) -> WssFrame {
    let mut tmp = [0_u8; 1_024];
    loop {
        if let Ok((frame, consumed)) = codec.decode(buf) {
            buf.drain(..consumed);
            return frame;
        }
        let n = stream.read(&mut tmp).expect("read wss bytes");
        assert!(n > 0, "unexpected eof waiting for wss frame");
        buf.extend_from_slice(&tmp[..n]);
    }
}

fn read_sse_until(stream: &mut TcpStream, needle: &str) -> String {
    let mut acc = String::new();
    let mut buf = [0_u8; 2_048];
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while !acc.contains(needle) {
        assert!(std::time::Instant::now() < deadline, "timed out waiting for '{needle}' in '{acc}'");
        let n = stream.read(&mut buf).expect("read sse chunk");
        assert!(n > 0, "unexpected eof waiting for '{needle}' in '{acc}'");
        acc.push_str(&String::from_utf8_lossy(&buf[..n]));
    }
    acc
}

fn read_cookie_credential(set_cookie: &str) -> String {
    set_cookie
        .split(';')
        .next()
        .and_then(|pair| pair.strip_prefix("csrf_token="))
        .expect("csrf_token= prefix")
        .to_owned()
}

fn ready_hooks() -> (Arc<orion_runtime::HookRegistry>, Arc<std::sync::atomic::AtomicBool>) {
    use std::sync::atomic::{AtomicBool, Ordering};
    let flag = Arc::new(AtomicBool::new(false));
    let f2 = Arc::clone(&flag);
    let mut reg = orion_runtime::HookRegistry::new();
    reg.subscribe("ready", orion_runtime::LifecycleEvent::ListenerReady, move |_| {
        f2.store(true, Ordering::Release);
    });
    (Arc::new(reg), flag)
}

async fn wait_ready(flag: &std::sync::atomic::AtomicBool) {
    for _ in 0..80 {
        if flag.load(std::sync::atomic::Ordering::Acquire) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("server did not emit ListenerReady in time");
}

#[test]
fn live_wss_socket_loop_handles_ping_message_broadcast_and_revocation() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime");
    rt.block_on(async {
        let addr = ephemeral_addr();
        let token = CancellationToken::new();
        let (hooks, ready) = ready_hooks();
        let mut auth = AuthRouter::new(vec![CredentialSource::ApiKey]);
        auth.add_api_key("wss-key-1", "alice").expect("add api key");

        let gateway = Arc::new(
            WssGateway::new(
                HandshakePolicy::new(["https://app.example.test"]),
                Arc::new(Mutex::new(RoomHub::new())),
            )
            .with_default_room("alerts")
            .with_on_message(|_cid, opcode, payload| {
                let mut reply = b"echo:".to_vec();
                reply.extend_from_slice(payload);
                Some(WssFrame {
                    fin: true,
                    opcode,
                    payload: reply,
                })
            }),
        );

        let app = AppBuilder::new()
            .with_mode(StartMode::Serve)
            .with_bind(BindAddress::Tcp(addr))
            .with_invoker(Arc::new(OkInvoker))
            .with_auth_router(Arc::new(auth))
            .with_wss_gateway(Arc::clone(&gateway))
            .with_hooks(hooks)
            .with_cancellation(token.clone())
            .build()
            .expect("build");
        let server = tokio::spawn(async move { app.run().await });
        wait_ready(&ready).await;

        let gw = Arc::clone(&gateway);
        tokio::task::spawn_blocking(move || {
            let mut ws = TcpStream::connect(addr).expect("connect wss");
            ws.set_read_timeout(Some(Duration::from_secs(2))).expect("timeout");
            ws.write_all(
                b"GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nOrigin: https://app.example.test\r\nx-api-key: wss-key-1\r\n\r\n",
            )
            .expect("write upgrade");
            let (head, mut rem) = read_until_double_crlf(&mut ws);
            assert!(head.starts_with("HTTP/1.1 101"), "{head}");
            for _ in 0..40 { if gw.active_live_sessions() == 1 { break; } std::thread::sleep(Duration::from_millis(15)); }
            assert_eq!(gw.active_live_sessions(), 1);

            let client_codec = WssFrameCodec::new(WssRole::Client, 64 * 1024);
            let mask = [0x12, 0x34, 0x56, 0x78];

            // 1. Ping -> Pong.
            ws.write_all(&client_codec.encode(
                &WssFrame {
                    fin: true,
                    opcode: WssOpcode::Ping,
                    payload: b"hb".to_vec(),
                },
                Some(mask),
            ))
            .expect("write ping");
            let pong = read_next_wss_frame(&mut ws, &mut rem, &client_codec);
            assert_eq!(pong.opcode, WssOpcode::Pong);
            assert_eq!(pong.payload, b"hb");

            // 2. Inbound text -> on_message echo.
            ws.write_all(&client_codec.encode(
                &WssFrame {
                    fin: true,
                    opcode: WssOpcode::Text,
                    payload: b"hi".to_vec(),
                },
                Some(mask),
            ))
            .expect("write text");
            let echoed = read_next_wss_frame(&mut ws, &mut rem, &client_codec);
            assert_eq!(echoed.opcode, WssOpcode::Text);
            assert_eq!(echoed.payload, b"echo:hi");

            // 3. Server-side broadcast pushes directly onto the live open socket.
            assert_eq!(gw.broadcast("alerts", b"pushed-live"), 1);
            let pushed = read_next_wss_frame(&mut ws, &mut rem, &client_codec);
            assert_eq!(pushed.opcode, WssOpcode::Text);
            assert_eq!(pushed.payload, b"pushed-live");

            // 4. Subject revocation delivers Close 1008 and ends the socket session.
            gw.revoke_subject("alice", u64::MAX);
            let closed = read_next_wss_frame(&mut ws, &mut rem, &client_codec);
            assert_eq!(closed.opcode, WssOpcode::Close);
            assert_eq!(u16::from_be_bytes([closed.payload[0], closed.payload[1]]), 1008);
            let mut eof = [0_u8; 16];
            assert_eq!(ws.read(&mut eof).expect("eof after close"), 0);
        })
        .await
        .expect("blocking client");

        for _ in 0..40 {
            if gateway.active_live_sessions() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert_eq!(gateway.active_live_sessions(), 0);
        token.cancel();
        server.await.expect("join").expect("run");
    });
}

#[test]
fn live_sse_streams_post_handler_events_replays_last_event_id_pings_and_caps_channels() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime");
    rt.block_on(async {
        let addr = ephemeral_addr();
        let token = CancellationToken::new();
        let (hooks, ready) = ready_hooks();
        let hub = Arc::new(SseHub::new(
            SseHubConfig::default()
                .with_max_channels(1)
                .with_replay_capacity(4)
                .with_keepalive_ms(40)
                .with_subscriber_buffer(16),
        ));
        hub.register_channel("/events", "t1");
        assert_eq!(hub.publish("/events", SseEvent::data("early-1")).expect("pub1"), 1);

        let app = AppBuilder::new()
            .with_mode(StartMode::Serve)
            .with_bind(BindAddress::Tcp(addr))
            .with_invoker(Arc::new(OkInvoker))
            .with_sse_hub(Arc::clone(&hub))
            .with_hooks(hooks)
            .with_cancellation(token.clone())
            .build()
            .expect("build");
        let server = tokio::spawn(async move { app.run().await });
        wait_ready(&ready).await;

        let hub_c = Arc::clone(&hub);
        tokio::task::spawn_blocking(move || {
            // Client 1 opens live channel /events.
            let mut s1 = TcpStream::connect(addr).expect("connect s1");
            s1.set_read_timeout(Some(Duration::from_secs(2))).expect("timeout");
            s1.write_all(b"GET /events HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .expect("write s1");
            let (head1, _) = read_until_double_crlf(&mut s1);
            assert!(head1.starts_with("HTTP/1.1 200 OK"), "{head1}");
            assert!(head1.contains("content-type: text/event-stream"), "{head1}");
            assert_eq!(hub_c.active_channels(), 1);

            // Receives keepalive ping while idle.
            let ping_text = read_sse_until(&mut s1, ": ping\n\n");
            assert!(ping_text.contains(": ping\n\n"), "expected keepalive ping: {ping_text}");

            // Server publishes live event asynchronously after connection is open.
            assert_eq!(hub_c.publish("/events", SseEvent::data("live-2")).expect("pub2"), 2);
            let live_text = read_sse_until(&mut s1, "live-2");
            assert!(live_text.contains("id: t1:2\n"), "{live_text}");
            assert!(live_text.contains("data: live-2\n"), "{live_text}");

            // Client 2 exceeds max_channels: 1 -> rejected 503.
            let mut s2 = TcpStream::connect(addr).expect("connect s2");
            s2.set_read_timeout(Some(Duration::from_secs(2))).expect("timeout");
            s2.write_all(b"GET /events HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .expect("write s2");
            let (head2, _) = read_until_double_crlf(&mut s2);
            assert!(head2.starts_with("HTTP/1.1 503"), "channel cap must reject 503: {head2}");

            // Drop Client 1, wait for lease release, then Client 3 replays from t1:1 -> gets t1:2.
            drop(s1);
            for _ in 0..40 {
                if hub_c.active_channels() == 0 {
                    break;
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            assert_eq!(hub_c.active_channels(), 0);

            let mut s3 = TcpStream::connect(addr).expect("connect s3");
            s3.set_read_timeout(Some(Duration::from_secs(2))).expect("timeout");
            s3.write_all(b"GET /events HTTP/1.1\r\nHost: localhost\r\nLast-Event-ID: t1:1\r\n\r\n")
                .expect("write s3");
            let (head3, _) = read_until_double_crlf(&mut s3);
            assert!(head3.starts_with("HTTP/1.1 200 OK"), "{head3}");
            let replay = read_sse_until(&mut s3, "id: t1:2\n");
            assert!(replay.contains("id: t1:2\n"), "must replay t1:2: {replay}");
            assert!(!replay.contains("id: t1:1\n"), "must not replay already-seen t1:1: {replay}");
            drop(s3);

            // Wait for channel slot free, then invalid tenant Last-Event-ID -> 400 and evicted cursor -> 410 Gone.
            for _ in 0..40 {
                if hub_c.active_channels() == 0 {
                    break;
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            let mut s4 = TcpStream::connect(addr).expect("connect s4");
            s4.set_read_timeout(Some(Duration::from_secs(2))).expect("timeout");
            s4.write_all(
                b"GET /events HTTP/1.1\r\nHost: localhost\r\nLast-Event-ID: other:1\r\nConnection: close\r\n\r\n",
            )
            .expect("write s4");
            let (head4, _) = read_until_double_crlf(&mut s4);
            assert!(head4.starts_with("HTTP/1.1 400"), "wrong tenant cursor must return 400: {head4}");

            for i in 3..=7 {
                let _ = hub_c.publish("/events", SseEvent::data(format!("ev-{i}"))).expect("overflow window");
            }
            let mut s5 = TcpStream::connect(addr).expect("connect s5");
            s5.set_read_timeout(Some(Duration::from_secs(2))).expect("timeout");
            s5.write_all(
                b"GET /events HTTP/1.1\r\nHost: localhost\r\nLast-Event-ID: t1:1\r\nConnection: close\r\n\r\n",
            )
            .expect("write s5");
            let (head5, _) = read_until_double_crlf(&mut s5);
            assert!(head5.starts_with("HTTP/1.1 410"), "evicted cursor must return 410 Gone: {head5}");
        })
        .await
        .expect("blocking sse client");

        token.cancel();
        server.await.expect("join").expect("run");
    });
}

#[test]
fn csrf_pipeline_issues_cookie_on_safe_request_and_rotates_on_mutation() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    rt.block_on(async {
        let mut pipeline = Pipeline::new().with_csrf_cookie_issuance(CsrfCookieMode::Secure).with_unsigned_csrf_tokens();
        let ctx = CallContext::new(
            TenantScope::Global,
            CorrelationId::new(Uuid::from_bytes([1; 16])),
            CancellationToken::new(),
            ReadConsistency::Primary,
            ProjectionRole::Public,
        );
        let invoker = OkInvoker;
        let get_call = OperationCall {
            operation: String::from("GET /items"),
            payload: Vec::new(),
            metadata: BTreeMap::new(),
        };
        let empty_hdrs = BTreeMap::new();
        let get_req = PipelineRequest::new(&ctx, &get_call, &invoker, &empty_hdrs, "GET", "/items");
        let get_out = pipeline.invoke(get_req).await.expect("GET succeeds");
        let cookie1 = get_out.metadata.get("set-cookie").expect("set-cookie issued on GET");
        assert!(cookie1.contains("SameSite=Strict; Secure"), "{cookie1}");
        let tok1 = read_cookie_credential(cookie1);
        assert_eq!(tok1.len(), 32);
        assert_eq!(get_out.metadata.get("x-csrf-token"), Some(&tok1));

        // Mutation with valid double-submit rotates cookie to a strictly different token.
        let post_call = OperationCall {
            operation: String::from("POST /items"),
            payload: Vec::new(),
            metadata: BTreeMap::new(),
        };
        let post_hdrs = BTreeMap::from([
            (String::from("cookie"), format!("csrf_token={tok1}")),
            (String::from("x-csrf-token"), tok1.clone()),
        ]);
        let post_req = PipelineRequest::new(&ctx, &post_call, &invoker, &post_hdrs, "POST", "/items");
        let post_out = pipeline.invoke(post_req).await.expect("POST with valid CSRF succeeds");
        let cookie2 = post_out
            .metadata
            .get("set-cookie")
            .expect("rotated set-cookie issued on POST");
        let tok2 = read_cookie_credential(cookie2);
        assert_eq!(tok2.len(), 32);
        assert_ne!(tok2, tok1, "CSRF token must rotate on mutation");
        assert_eq!(post_out.metadata.get("x-csrf-token"), Some(&tok2));

        // Mutation reusing stale/mismatched token is rejected 403.
        let bad_hdrs = BTreeMap::from([
            (String::from("cookie"), format!("csrf_token={tok2}")),
            (String::from("x-csrf-token"), tok1),
        ]);
        let bad_req = PipelineRequest::new(&ctx, &post_call, &invoker, &bad_hdrs, "POST", "/items");
        let err = pipeline.invoke(bad_req).await.expect_err("mismatched CSRF rejects");
        assert_eq!(err.kind(), ErrorKind::Forbidden);
    });
}

#[test]
fn dynamic_etag_answers_304_on_matching_if_none_match() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    rt.block_on(async {
        let mut pipeline = Pipeline::new().with_dynamic_etag();
        let ctx = CallContext::new(
            TenantScope::Global,
            CorrelationId::new(Uuid::from_bytes([2; 16])),
            CancellationToken::new(),
            ReadConsistency::Primary,
            ProjectionRole::Public,
        );
        let invoker = OkInvoker;
        let call = OperationCall {
            operation: String::from("GET /asset"),
            payload: Vec::new(),
            metadata: BTreeMap::new(),
        };
        let empty: BTreeMap<String, String> = BTreeMap::new();
        let first = PipelineRequest::new(&ctx, &call, &invoker, &empty, "GET", "/asset");
        let out = pipeline.invoke(first).await.expect("first GET succeeds");
        let etag = out.metadata.get("etag").expect("weak etag attached").clone();
        assert!(etag.starts_with("W/\"") && etag.ends_with('"'), "weak validator shape: {etag}");
        assert!(!out.payload.is_empty(), "first response carries the body");

        let strong_form = etag.trim_start_matches("W/").to_owned();
        for candidate in [etag.clone(), strong_form, String::from("*"), format!("\"stale\", {etag}")] {
            let hdrs = BTreeMap::from([(String::from("if-none-match"), candidate.clone())]);
            let req = PipelineRequest::new(&ctx, &call, &invoker, &hdrs, "GET", "/asset");
            let hit = pipeline.invoke(req).await.expect("conditional GET succeeds");
            assert_eq!(hit.status, 304, "matching candidate {candidate} answers 304");
            assert!(hit.payload.is_empty(), "304 carries no body for {candidate}");
            assert_eq!(hit.metadata.get("etag"), Some(&etag), "304 keeps the validator");
        }
        let miss_hdrs = BTreeMap::from([(String::from("if-none-match"), String::from("\"other\""))]);
        let miss = PipelineRequest::new(&ctx, &call, &invoker, &miss_hdrs, "GET", "/asset");
        let miss_out = pipeline.invoke(miss).await.expect("non-matching GET succeeds");
        assert_eq!(miss_out.status, 200, "non-matching candidate keeps 200");
        assert!(!miss_out.payload.is_empty(), "non-matching candidate keeps the body");

        let post = PipelineRequest::new(&ctx, &call, &invoker, &empty, "POST", "/asset");
        let post_out = pipeline.invoke(post).await.expect("POST succeeds");
        assert!(!post_out.metadata.contains_key("etag"), "no dynamic etag outside GET/HEAD");

        let mut plain = Pipeline::new();
        let plain_req = PipelineRequest::new(&ctx, &call, &invoker, &empty, "GET", "/asset");
        let plain_out = plain.invoke(plain_req).await.expect("opt-out pipeline succeeds");
        assert!(!plain_out.metadata.contains_key("etag"), "etag stays opt-in");
    });
}
