//! Scenario, adversarial, and 1,000-case property tests for `orion-transport-wss`.

use orion_contracts::test_util::Xoshiro256StarStar;
use orion_contracts::{BoxFuture, DomainError, PubSubPort};
use orion_resilience::{RateLimitDimension, RateLimiter, ResilienceError};
use orion_transport_wss::{
    HandshakePolicy, RoomHub, WssClient, WssError, WssFrame, WssFrameCodec,
    WssMessageReassembler, WssOpcode, WssRole, parse_h1_upgrade_request, parse_h2_connect_request,
};

struct StubPubSub;

impl PubSubPort for StubPubSub {
    fn publish<'a>(&'a self, _topic: &'a str, _payload: &'a [u8]) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async { Ok(()) })
    }
}

#[test]
fn h1_101_h2_200_and_origin_fail_closed() {
    let mut policy = HandshakePolicy::new(["https://app.example.test"]);
    policy.supported_subprotocols.push(String::from("orion.v1"));

    let valid_h1 = "GET /ws HTTP/1.1\r\nHost: api.example.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nOrigin: https://app.example.test\r\nSec-WebSocket-Protocol: chat, orion.v1\r\n\r\n";
    let resp = parse_h1_upgrade_request(valid_h1, &policy).expect("valid 101");
    assert_eq!(resp.accept_key, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    assert_eq!(resp.subprotocol.as_deref(), Some("orion.v1"));
    assert!(String::from_utf8_lossy(&resp.to_http_bytes()).starts_with("HTTP/1.1 101"));

 //: missing or untrusted Origin rejected fail-closed.
    let no_origin = "GET /ws HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
    assert_eq!(parse_h1_upgrade_request(no_origin, &policy), Err(WssError::ProtocolError));

 //: RFC 8441 HTTP/2 Extended CONNECT returns 200 without Sec-WebSocket-Accept.
    let h2 = parse_h2_connect_request(
        "CONNECT",
        "websocket",
        Some("https://app.example.test"),
        Some("orion.v1"),
        &policy,
    )
    .expect("rfc 8441");
    assert_eq!(h2.status, 200);
    assert_eq!(h2.subprotocol.as_deref(), Some("orion.v1"));
}

#[test]
fn control_limits_utf8_1007_and_interleaved_ping_reassembly() {
    let server = WssFrameCodec::new(WssRole::Server, 4_096);

 //: fragmented Ping or control > 125B rejected with 1002.
    let frag_ping = [0x09_u8, 0x80, 1, 2, 3, 4];
    assert_eq!(server.decode(&frag_ping), Err(WssError::ProtocolError));

 //: invalid UTF-8 in Text frame rejected with 1007.
    let bad_utf8 = WssFrame {
        fin: true,
        opcode: WssOpcode::Text,
        payload: vec![0xff, 0xfe],
    };
    let wire = WssFrameCodec::new(WssRole::Client, 4_096).encode(&bad_utf8, Some([1, 2, 3, 4]));
    assert_eq!(server.decode(&wire), Err(WssError::InvalidPayloadData));

 //: FIN=0 Text -> interleaved Ping -> Continuation FIN=1.
    let client = WssFrameCodec::new(WssRole::Client, 4_096);
    let f1 = client.encode(
        &WssFrame {
            fin: false,
            opcode: WssOpcode::Text,
            payload: b"hello ".to_vec(),
        },
        Some([5, 6, 7, 8]),
    );
    let ping = client.encode(
        &WssFrame {
            fin: true,
            opcode: WssOpcode::Ping,
            payload: b"hb".to_vec(),
        },
        Some([5, 6, 7, 8]),
    );
    let f2 = client.encode(
        &WssFrame {
            fin: true,
            opcode: WssOpcode::Continuation,
            payload: b"world".to_vec(),
        },
        Some([5, 6, 7, 8]),
    );

    let mut reassembler = WssMessageReassembler::new(4_096);
    let (d1, _) = server.decode(&f1).expect("f1");
    assert_eq!(reassembler.push(d1).expect("p1"), None);
    let (dp, _) = server.decode(&ping).expect("ping");
    assert_eq!(reassembler.push(dp).expect("pp").expect("ping out").opcode, WssOpcode::Ping);
    let (d2, _) = server.decode(&f2).expect("f2");
    let assembled = reassembler.push(d2).expect("p2").expect("text out");
    assert_eq!(assembled.payload, b"hello world");
}

#[test]
fn room_hub_revocation_slow_consumer_and_wss_client() {
    let mut hub = RoomHub::with_capacity(2);
    hub.join("room-1", "c1");
    hub.join("room-1", "c2");
    hub.bind_session("c1", "user-a", 100);
    hub.bind_session("c2", "user-b", 200);

 // Slow consumer eviction after inbox capacity (2) exceeded.
    assert_eq!(hub.broadcast("room-1", b"m1").len(), 2);
    assert_eq!(hub.broadcast("room-1", b"m2").len(), 2);
    assert_eq!(hub.broadcast("room-1", b"m3").len(), 0);

    hub.join("room-1", "c1");
    hub.bind_session("c1", "user-a", 100);
    let revoked = hub.revoke_subject("user-a", 150);
    assert_eq!(revoked.len(), 1);
    assert_eq!(revoked[0].0, "c1");

    hub.join("room-1", "c3");

    {
        let mut f = core::pin::pin!(hub.broadcast_distributed("room-1", b"dist", &StubPubSub));
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        let std::task::Poll::Ready(res) = f.as_mut().poll(&mut cx) else {
            panic!("expected ready future");
        };
        assert_eq!(res.expect("pubsub").len(), 1);
    }
    let drained = hub.shutdown_drain();
    assert_ne!(drained.len(), 0);

    let mut client = WssClient::new(4_096, 100, 1_000, 3);
    assert_ne!(client.encode_pong(b"hb", [1, 2, 3, 4]).len(), 0);
    assert_ne!(client.encode_close_going_away([1, 2, 3, 4]).len(), 0);
    assert_eq!(client.next_reconnect_delay_ms(), Some(100));
    client.reset_reconnect();
    assert_eq!(client.next_reconnect_delay_ms(), Some(100));
}

#[test]
fn property_1000_cases_arbitrary_split_invariance() {
    let mut rng = Xoshiro256StarStar::from_env_or_default(0x9227_0001);
    let client = WssFrameCodec::new(WssRole::Client, 4_096);
    let server = WssFrameCodec::new(WssRole::Server, 4_096);
    for idx in 0..1_000_u64 {
        let len = usize::try_from(rng.gen_u64_below(200)).unwrap_or(0);
        let payload = vec![u8::try_from(idx % 251).unwrap_or(0); len];
        let mask = [
            u8::try_from(idx & 0xff).unwrap_or(0),
            u8::try_from((idx >> 8) & 0xff).unwrap_or(0),
            0xaa,
            0x55,
        ];
        let wire = client.encode(
            &WssFrame {
                fin: true,
                opcode: WssOpcode::Binary,
                payload: payload.clone(),
            },
            Some(mask),
        );
        let split = usize::try_from(rng.gen_u64_below(u64::try_from(wire.len()).unwrap_or(1)))
            .unwrap_or(0);
        if split < wire.len() {
            assert_eq!(server.decode(&wire[..split]), Err(WssError::Incomplete));
        }

        // Feed arbitrary TCP-sized chunks back through the real decoder and reassembler.
        let mut buffered = Vec::new();
        let mut reassembler = WssMessageReassembler::new(4_096);
        let mut assembled = None;
        let chunk_size = split.max(1);
        for chunk in wire.chunks(chunk_size) {
            buffered.extend_from_slice(chunk);
            match server.decode(&buffered) {
                Ok((frame, used)) => {
                    buffered.drain(..used);
                    if let Some(message) = reassembler.push(frame).expect("push fragment") {
                        assembled = Some(message);
                    }
                }
                Err(WssError::Incomplete) => {}
                Err(err) => panic!("unexpected decode error: {err}"),
            }
        }
        assert_eq!(assembled.expect("assembled message").payload, payload);
    }
}

#[test]
fn rfc6455_hostile_lengths_rsv_and_close_codes_are_rejected() {
    let server = WssFrameCodec::new(WssRole::Server, 65_536);
    let client = WssFrameCodec::new(WssRole::Client, 65_536);

    let rsv = [0xc1_u8, 0x80, 0, 0, 0, 0];
    assert_eq!(server.decode(&rsv), Err(WssError::ProtocolError));

    let oversized_control = [0x89_u8, 0xfe, 0x00, 0x7e, 0, 0, 0, 0];
    assert_eq!(server.decode(&oversized_control), Err(WssError::ProtocolError));

    let msb_length = [0x82_u8, 0xff, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    assert_eq!(server.decode(&msb_length), Err(WssError::ProtocolError));

    let noncanonical16 = [0x82_u8, 0xfe, 0x00, 0x02, 0, 0, 0, 0, b'a', b'b'];
    assert_eq!(server.decode(&noncanonical16), Err(WssError::ProtocolError));

    let noncanonical64 = [
        0x82_u8, 0xff, 0, 0, 0, 0, 0, 0, 0, 0x05, 0, 0, 0, 0, b'h', b'e', b'l', b'l', b'o',
    ];
    assert_eq!(server.decode(&noncanonical64), Err(WssError::ProtocolError));

    for code in [
        0x00_03_u16,
        0x03_ed,
        0x03_ee,
        0x03_f7,
        0x03_fd,
        0x03_fe,
        0x03_ff,
        0x05_dc,
        0x0b_b7,
    ] {
        let close = WssFrame {
            fin: true,
            opcode: WssOpcode::Close,
            payload: code.to_be_bytes().to_vec(),
        };
        let wire = client.encode(&close, Some([1, 2, 3, 4]));
        assert_eq!(server.decode(&wire), Err(WssError::ProtocolError));
    }
    let bad_reason = WssFrame {
        fin: true,
        opcode: WssOpcode::Close,
        payload: vec![0x03, 0xe8, 0xff],
    };
    let wire = client.encode(&bad_reason, Some([1, 2, 3, 4]));
    assert_eq!(server.decode(&wire), Err(WssError::InvalidPayloadData));

    let valid_close = WssFrame {
        fin: true,
        opcode: WssOpcode::Close,
        payload: b"\x03\xe8ok".to_vec(),
    };
    let wire = client.encode(&valid_close, Some([1, 2, 3, 4]));
    assert_eq!(server.decode(&wire).expect("valid close").0.payload, valid_close.payload);
}

#[test]
fn client_answers_ping_with_masked_pong_and_ignores_other_frames() {
    use orion_transport_wss::{WssFrame, WssFrameCodec, WssOpcode, WssRole};
    let server = WssFrameCodec::new(WssRole::Server, 4_096);
    let ping = server.encode(&WssFrame { fin: true, opcode: WssOpcode::Ping, payload: b"hb".to_vec() }, None);
    let client = WssClient::new(4_096, 100, 1_000, 3);
    let reply = client.answer_ping(&ping, [1, 2, 3, 4]).expect("pong");
    let (decoded, _) = server.decode(&reply).expect("server decodes masked pong");
    assert_eq!(decoded.opcode, WssOpcode::Pong);
    assert_eq!(decoded.payload, b"hb");
    let text = server.encode(&WssFrame { fin: true, opcode: WssOpcode::Text, payload: b"hi".to_vec() }, None);
    assert!(client.answer_ping(&text, [1, 2, 3, 4]).is_none());
    assert!(client.answer_ping(b"\x82garbage", [1, 2, 3, 4]).is_none());
}

#[test]
fn session_frame_and_byte_quotas_reject_only_the_offending_client() {
    let mut hub = RoomHub::new().with_session_frame_quota(2, 1_000, 64);
    hub.bind_session("c1", "u1", 0);
    hub.bind_session("c2", "u2", 0);
    assert!(hub.admit_client_frame("c1", 8, 0).is_ok());
    assert!(hub.admit_client_frame("c1", 8, 10).is_ok());
    assert_eq!(
        hub.admit_client_frame("c1", 8, 20),
        Err(ResilienceError::RateLimited)
    );
    assert!(hub.admit_client_frame("c2", 8, 20).is_ok(), "neighbor unaffected");
    assert_eq!(
        hub.admit_client_frame("c2", 65, 20),
        Err(ResilienceError::BandwidthExceeded)
    );
    assert_eq!(
        hub.admit_client_frame("unknown", 8, 20),
        Err(ResilienceError::RateLimited)
    );
    assert!(hub.admit_client_frame("c1", 8, 1_100).is_ok(), "window recovery");
}

#[test]
fn identical_session_keys_in_separate_limiters_are_independent() {
    let key = RateLimitDimension::Identity.scoped_key("c1");
    let mut first = RateLimiter::new(1, 1_000);
    let mut second = RateLimiter::new(1, 1_000);
    assert!(first.check_and_consume(&key, 0).is_ok());
    assert!(first.check_and_consume(&key, 0).is_err());
    assert!(second.check_and_consume(&key, 0).is_ok());
}
