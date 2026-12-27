    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    use orion_contracts::ErrorKind;
    use orion_transport_wss::{HandshakePolicy, RoomHub, WssFrameCodec, WssRole};

    use super::WssGateway;

    const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
    const ORIGIN: &str = "https://app.example.test";

    fn request(method: &str, headers: &[(&str, &str)]) -> crate::http_server::HttpRequest {
        crate::http_server::HttpRequest {
            method: String::from(method),
            path: String::from("/ws"),
            headers: headers
                .iter()
                .map(|(name, value)| (String::from(*name), String::from(*value)))
                .collect::<BTreeMap<_, _>>(),
            body: Vec::new(),
            is_http2: false,
        }
    }

    fn gateway() -> WssGateway {
        WssGateway::new(
            HandshakePolicy::new([ORIGIN]),
            Arc::new(Mutex::new(RoomHub::new())),
        )
    }

    fn h1_headers() -> [(&'static str, &'static str); 5] {
        [
            ("upgrade", "websocket"),
            ("connection", "Upgrade"),
            ("sec-websocket-version", "13"),
            ("sec-websocket-key", KEY),
            ("origin", ORIGIN),
        ]
    }

    #[test]
    fn h1_upgrade_renders_101_and_h2_renders_200_without_accept() {
        let gateway = gateway();
        let h1 = gateway
            .dispatch_upgrade(&request("GET", &h1_headers()), 1_000)
            .expect("upgrade")
            .expect("valid");
        assert_eq!(h1.status, 101);
        let head = String::from_utf8_lossy(&h1.body);
        assert!(head.contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
        assert!(head.contains("HTTP/1.1 101"));

        let h2 = gateway
            .dispatch_upgrade(
                &request(
                    "CONNECT",
                    &[
                        (":protocol", "websocket"),
                        ("origin", ORIGIN),
                        ("sec-websocket-protocol", "orion.v1"),
                    ],
                ),
                1_000,
            )
            .expect("upgrade")
            .expect("valid");
        assert_eq!(h2.status, 200);
        assert!(!String::from_utf8_lossy(&h2.body).contains("Sec-WebSocket-Accept"));
    }

    #[test]
    fn missing_or_hostile_origin_is_rejected_fail_closed() {
        let gateway = gateway();
        let mut headers = h1_headers();
        headers[4] = ("origin", "https://evil.example.test");
        let hostile = gateway
            .dispatch_upgrade(&request("GET", &headers), 1_000)
            .expect("upgrade")
            .expect_err("hostile origin");
        assert_eq!(hostile.kind(), ErrorKind::Forbidden);
        let mut missing = h1_headers();
        missing[4] = ("origin", "");
        let missing = gateway
            .dispatch_upgrade(&request("GET", &missing), 1_000)
            .expect("upgrade")
            .expect_err("missing origin");
        assert_eq!(missing.code(), "WSS_HANDSHAKE_REJECTED");
    }

    #[test]
    fn ordinary_http_is_ignored() {
        let gateway = gateway();
        assert_eq!(
            gateway.dispatch_upgrade(&request("GET", &[("accept", "application/json")]), 0),
            None
        );
    }

    #[test]
    fn keepalive_tick_pings_then_evicts_stale_session() {
        let gateway = gateway();
        let _h1 = gateway
            .dispatch_upgrade(&request("GET", &h1_headers()), 0)
            .expect("upgrade")
            .expect("valid");
        gateway.tick(20_000);
        assert_eq!(gateway.outbox_snapshot(), Vec::new());
        gateway.tick(23_000);
        let ping = gateway.outbox_snapshot();
        assert_eq!(ping.len(), 1);
        let codec = WssFrameCodec::new(WssRole::Client, 125);
        let (frame, _) = codec.decode(&ping[0].1).expect("ping frame");
        assert_eq!(frame.opcode, orion_transport_wss::WssOpcode::Ping);

        gateway
            .hub()
            .lock()
            .expect("lock")
            .observe_pong(&ping[0].0, 23_000);
        gateway.tick(60_000);
        let repeated = gateway.outbox_snapshot();
        assert_eq!(repeated.len(), 2);
        let (ping_again, _) = codec.decode(&repeated[1].1).expect("second ping");
        assert_eq!(ping_again.opcode, orion_transport_wss::WssOpcode::Ping);
        gateway.tick(83_001);
        let stale = gateway.outbox_snapshot();
        assert_eq!(stale.len(), 3);
        let (frame, _) = codec.decode(&stale[2].1).expect("close frame");
        assert_eq!(frame.opcode, orion_transport_wss::WssOpcode::Close);
        let code = u16::from_be_bytes([frame.payload[0], frame.payload[1]]);
        assert_eq!(code, 1001);
    }

    #[test]
    fn consumer_drains_frames_and_records_pongs() {
        let gateway = gateway();
        gateway.hub().lock().expect("lock").bind_session("c1", "u1", 0);
        gateway.observe_pong("c1", 10_000);
        gateway.tick(23_000);
        assert_eq!(gateway.outbox_snapshot(), Vec::new());
        gateway.tick(33_000);
        let queued = gateway.drain_outbox();
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].0, "c1");
        assert_eq!(gateway.drain_outbox(), Vec::new());
        gateway.revoke_subject("u1", 20_000);
        assert_eq!(gateway.drain_outbox().len(), 1);
    }

    #[test]
    fn revoke_and_shutdown_emit_lifecycle_frames() {
        let gateway = gateway();
        let hub = gateway.hub();
        hub.lock().expect("lock").bind_session("c1", "user-a", 100);
        gateway.revoke_subject("user-a", 150);
        let revoked = gateway.outbox_snapshot();
        assert_eq!(revoked.len(), 1);
        let codec = WssFrameCodec::new(WssRole::Client, 125);
        let (frame, _) = codec.decode(&revoked[0].1).expect("revoke frame");
        assert_eq!(frame.opcode, orion_transport_wss::WssOpcode::Close);
        assert_eq!(u16::from_be_bytes([frame.payload[0], frame.payload[1]]), 1008);

        hub.lock().expect("lock").bind_session("c2", "user-b", 200);
        gateway.shutdown_drain();
        let drained = gateway.outbox_snapshot();
        assert_eq!(drained.len(), 2);
        let (drain_frame, _) = codec.decode(&drained[1].1).expect("drain frame");
        assert_eq!(drain_frame.opcode, orion_transport_wss::WssOpcode::Close);
        assert_eq!(
            u16::from_be_bytes([drain_frame.payload[0], drain_frame.payload[1]]),
            1001
        );
        assert_eq!(gateway.broadcast("none", b"x"), 0);
    }

#[test]
fn broadcast_delivers_only_to_room_members_and_leaves_foreign_inbox_untouched() {
    let gateway = gateway();
    let hub = gateway.hub();
    {
        let mut hub = hub.lock().expect("lock");
        hub.bind_session("member", "u1", 0);
        hub.bind_session("outsider", "u2", 0);
        hub.join("room", "member");
        hub.join("other", "outsider");
        assert_eq!(hub.broadcast("other", b"prior"), vec![String::from("outsider")]);
    }
    assert_eq!(gateway.broadcast("room", b"payload"), 1);
    {
        let mut hub = hub.lock().expect("lock");
        assert_eq!(hub.drain_client("outsider"), vec![b"prior".to_vec()]);
        assert_eq!(hub.drain_client("member"), vec![b"payload".to_vec()]);
    }
    assert!(
        gateway.outbox_snapshot().iter().all(|(id, _)| id != "outsider"),
        "broadcast never enqueues foreign client"
    );
}

#[test]
fn broadcast_all_deduplicates_sessions_and_room_members_once() {
    let gateway = gateway();
    let hub = gateway.hub();
    let delivered = {
        let mut hub = hub.lock().expect("lock");
        hub.bind_session("a", "ua", 0);
        hub.bind_session("b", "ub", 0);
        hub.join("r1", "a");
        hub.join("r2", "a");
        hub.join("r2", "c");
        hub.broadcast_all(b"all")
    };
    assert_eq!(
        delivered,
        vec![String::from("a"), String::from("b"), String::from("c")],
        "union sorted and deduplicated"
    );
}

#[cfg(feature = "auth")]
#[test]
fn upgrade_auth_is_fail_closed_unless_anonymous_is_explicitly_enabled() {
    use orion_auth::{AuthRouter, CredentialSource};
    use orion_contracts::ErrorKind;

    let mut router = AuthRouter::new(vec![CredentialSource::ApiKey]);
    router.add_api_key("k1", "alice").expect("api key");
    let anonymous_req = request("GET", &h1_headers());
    let err = crate::wss_session::resolve_upgrade_subject(&anonymous_req, Some(&router), crate::wss_session::UpgradeAuth::Required)
        .expect_err("anonymous rejected by default");
    assert_eq!(err.kind(), ErrorKind::Unauthorized);
    assert_eq!(err.code(), "WSS_AUTH_REQUIRED");
    assert_eq!(
        crate::wss_session::resolve_upgrade_subject(&anonymous_req, Some(&router), crate::wss_session::UpgradeAuth::AnonymousAllowed)
            .expect("explicit opt-in"),
        ""
    );
    let mut authed = request("GET", &h1_headers());
    authed
        .headers
        .insert(String::from("x-api-key"), String::from("k1"));
    assert_eq!(
        crate::wss_session::resolve_upgrade_subject(&authed, Some(&router), crate::wss_session::UpgradeAuth::Required)
            .expect("credential authenticates"),
        "alice"
    );
    assert!(!gateway().allows_anonymous_upgrade());
    assert!(gateway().with_anonymous_upgrade().allows_anonymous_upgrade());
}
