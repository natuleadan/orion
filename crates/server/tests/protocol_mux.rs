//! `ProtocolMux`, H2 Rapid Reset, MCP origin guard, and corpus replay tests for `orion-facade`.

use std::fs;
use std::path::Path;

use orion_contracts::{EntropySource, ErrorKind};
use orion_adapters::{McpOriginGuard, ToolAccess, ToolCallKind, ToolPolicy}; use orion_mux::{DetectedProtocol, RapidResetGuard, fuzz_parse_mux, sniff_preface};

#[test]
fn h2_rst_stream_frames_trip_rapid_reset_guard() {
    use orion_mux::ProtocolMux;

    let mux = ProtocolMux::new();
    let frame = [0_u8, 0, 4, 0x03, 0, 0, 0, 0, 1, 0, 0, 0, 0];
    assert!(mux.observe_h2_frame(&frame, 0).is_none());
    assert!(mux.observe_h2_frame(&frame, 1).is_none());
    assert!(mux.observe_h2_frame(&frame, 2).is_none());
    let error = mux.observe_h2_frame(&frame, 3).expect("guard trips");
    assert_eq!(error.code(), "H2_RAPID_RESET");
    assert!(mux.observe_h2_frame(&[0_u8; 4], 3).is_none());
}

#[test]
fn uds_peer_policy_authorizes_by_uid_or_gid() {
    use orion_contracts::PeerCredentials;
    use orion_adapters::McpOriginGuard; use orion_mux::UdsPeerPolicy;

    let guard = McpOriginGuard::new(["https://app.example.com"])
        .with_peer_policy(UdsPeerPolicy::new([1000], [2000]));
    let allowed = PeerCredentials {
        uid: 1000,
        gid: 3000,
        pid: Some(10),
    };
    let denied = PeerCredentials {
        uid: 4000,
        gid: 3000,
        pid: Some(11),
    };
    assert!(guard.validate_peer(&allowed).is_ok());
    assert_eq!(
        guard.validate_peer(&denied).unwrap_err().code(),
        "UDS_PEER_DENIED"
    );
}

#[test]
fn mux_preface_sniffing_rapid_reset_and_mcp_origin_guard() {
    assert_eq!(sniff_preface(b"\x16\x03\x01\x00\x05"), DetectedProtocol::Tls);
    assert_eq!(
        sniff_preface(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"),
        DetectedProtocol::Http2Cleartext
    );
    assert_eq!(sniff_preface(b"GET /health HTTP/1.1\r\n"), DetectedProtocol::Http1);
    assert_eq!(sniff_preface(b"PRI *"), DetectedProtocol::Unknown);

    let mut rr = RapidResetGuard::new(2, 1_000);
    rr.record_reset(10).expect("1");
    rr.record_reset(20).expect("2");
    assert_eq!(
        rr.record_reset(30).unwrap_err().kind(),
        ErrorKind::RateLimited
    );

    let mcp = McpOriginGuard::new(["https://app.example.com"]);
    mcp.validate_origin(Some("https://app.example.com"))
        .expect("allowed origin");
    assert_eq!(
        mcp.validate_origin(None).unwrap_err().kind(),
        ErrorKind::Forbidden
    );
    assert_eq!(
        mcp.validate_origin(Some("https://evil.test")).unwrap_err().kind(),
        ErrorKind::Forbidden
    );
}

#[test]
fn mcp_tool_policy_gates_role_read_only_and_payload() {
    let policy = ToolPolicy::new(Some("admin"), ToolAccess::ReadOnly, 64);
    policy
        .check(Some("admin"), ToolCallKind::Read, 64)
        .expect("allowed");
    assert_eq!(
        policy
            .check(Some("viewer"), ToolCallKind::Read, 1)
            .unwrap_err()
            .kind(),
        ErrorKind::Forbidden
    );
    assert_eq!(
        policy
            .check(Some("admin"), ToolCallKind::Write, 1)
            .unwrap_err()
            .kind(),
        ErrorKind::Forbidden
    );
    assert_eq!(
        policy
            .check(Some("admin"), ToolCallKind::Read, 65)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );
    ToolPolicy::new(None::<String>, ToolAccess::ReadWrite, 0)
        .check(None, ToolCallKind::Read, 0)
        .expect("open policy");
}

#[test]
fn replay_frozen_mux_preface_corpus_with_assertions() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../mux/tests/corpus/mux");
    let mut count = 0_usize;
    for entry in fs::read_dir(&dir).expect("corpus/mux").flatten() {
        if entry.path().is_file() {
            let bytes = fs::read(entry.path()).expect("seed");
            fuzz_parse_mux(&bytes);
            count += 1;
        }
    }
    assert!(count >= 4, "corpus/mux must have at least 4 seeds");
    let h2 = fs::read(dir.join("seed_01_h2.bin")).expect("h2");
    assert_eq!(sniff_preface(&h2), DetectedProtocol::Http2Cleartext);
    let tls = fs::read(dir.join("seed_02_tls.bin")).expect("tls");
    assert_eq!(sniff_preface(&tls), DetectedProtocol::Tls);
}

#[test]
fn adapter_boot_and_shutdown_order_follow_dag() {
    use orion_mux::{adapter_boot_order, adapter_shutdown_order};

    let defs: &[(&str, &[&str])] = &[
        ("rest", &[]),
        ("wss", &["rest"]),
        ("grpc", &["rest"]),
        ("mux", &["wss", "grpc"]),
    ];
    let boot = adapter_boot_order(defs).expect("dag");
    assert_eq!(boot.first(), Some(&"rest"));
    assert_eq!(boot.last(), Some(&"mux"));
    let drain = adapter_shutdown_order(defs).expect("reverse");
    assert_eq!(drain.first(), Some(&"mux"));
    assert_eq!(drain.last(), Some(&"rest"));
    assert!(adapter_boot_order(&[("a", &["b"]), ("b", &["a"])]).is_err());
}

#[test]
fn wss_wire_frames_propagate_data_and_close_between_distinct_peers() {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::thread;

    use orion_adapters::{BidiSession, DecodesWireFrames, WireSession, WssWireDecoder};
    use orion_transport_wss::{WssClient, WssFrame, WssFrameCodec, WssOpcode, WssRole};

    fn feed<D: DecodesWireFrames<String>>(
        peer: &mut WireSession<String, WssClient, D>,
        stream: &mut TcpStream,
        pending: &mut Vec<u8>,
    ) -> usize {
        let mut chunk = [0_u8; 1_024];
        loop {
            let read = stream.read(&mut chunk).expect("read wire frame");
            assert!(read > 0, "peer closed before sending frame");
            pending.extend_from_slice(&chunk[..read]);
            let count = peer.ingest_wire(pending, 0).expect("ingest wire frame");
            if count > 0 {
                pending.clear();
                return count;
            }
        }
    }

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
    let addr = listener.local_addr().expect("local addr");
    let peer = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let codec = WssFrameCodec::new(WssRole::Server, 4_096);
        let mut peer = WireSession::new(
            BidiSession::<String, WssClient>::new(4, WssClient::new(4_096, 50, 400, 2)),
            WssWireDecoder::new(WssRole::Server, 4_096),
        );
        let mut pending = Vec::new();
        assert_eq!(feed(&mut peer, &mut stream, &mut pending), 1);
        assert_eq!(peer.session_mut().recv().as_deref(), Some("bulk-1"));
        assert!(!peer.session().is_cancelled());
        let control = codec.encode(
            &WssFrame {
                fin: true,
                opcode: WssOpcode::Text,
                payload: b"control-back".to_vec(),
            },
            None,
        );
        stream.write_all(&control).expect("send control");
        assert_eq!(feed(&mut peer, &mut stream, &mut pending), 1);
        assert!(peer.session().is_cancelled());
        assert_eq!(peer.session_mut().recv(), None);
    });

    let mut stream = TcpStream::connect(addr).expect("connect");
    let codec = WssFrameCodec::new(WssRole::Client, 4_096);
    let mut session = WireSession::new(
        BidiSession::<String, WssClient>::new(4, WssClient::new(4_096, 50, 400, 2)),
        WssWireDecoder::new(WssRole::Client, 4_096),
    );
    let data = codec.encode(
        &WssFrame {
            fin: true,
            opcode: WssOpcode::Text,
            payload: b"bulk-1".to_vec(),
        },
        Some([1, 2, 3, 4]),
    );
    stream.write_all(&data).expect("send data");
    let mut pending = Vec::new();
    assert_eq!(feed(&mut session, &mut stream, &mut pending), 1);
    assert_eq!(session.session_mut().recv().as_deref(), Some("control-back"));
    let close = codec.encode(
        &WssFrame {
            fin: true,
            opcode: WssOpcode::Close,
            payload: vec![0x03, 0xe9, b'b', b'y', b'e'],
        },
        Some([5, 6, 7, 8]),
    );
    stream.write_all(&close).expect("send close");
    peer.join().expect("peer");
}

#[test]
fn grpc_wire_trailers_cancel_peer_without_shared_token() {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::thread;

    use orion_adapters::{BidiSession, GrpcWireDecoder, WireSession};
    use orion_transport_grpc::{
        GrpcClient, GrpcCompression, GrpcStatus, build_trailers_only_headers, encode_grpc_frame,
    };

    fn feed(
        peer: &mut WireSession<String, GrpcClient, GrpcWireDecoder>,
        stream: &mut TcpStream,
        pending: &mut Vec<u8>,
    ) -> usize {
        let mut chunk = [0_u8; 1_024];
        loop {
            let read = stream.read(&mut chunk).expect("read wire bytes");
            assert!(read > 0, "peer closed before sending frame");
            pending.extend_from_slice(&chunk[..read]);
            let count = peer.ingest_wire(pending, 0).expect("ingest wire frame");
            if count > 0 {
                pending.clear();
                return count;
            }
        }
    }

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
    let addr = listener.local_addr().expect("local addr");
    let peer = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let mut peer = WireSession::new(
            BidiSession::<String, GrpcClient>::new(4, GrpcClient::new(16, 1_000)),
            GrpcWireDecoder::new(1_024),
        );
        let mut pending = Vec::new();
        assert_eq!(feed(&mut peer, &mut stream, &mut pending), 1);
        assert_eq!(peer.session_mut().recv().as_deref(), Some("grpc-bulk"));
        assert!(!peer.session().is_cancelled());
        let reply = encode_grpc_frame(GrpcCompression::Uncompressed, b"grpc-control", 1_024)
            .expect("encode");
        stream.write_all(&reply).expect("reply");
        assert_eq!(feed(&mut peer, &mut stream, &mut pending), 1);
        assert!(peer.session().is_cancelled());
        assert_eq!(peer.session_mut().recv(), None);
    });

    let mut stream = TcpStream::connect(addr).expect("connect");
    let mut session = WireSession::new(
        BidiSession::<String, GrpcClient>::new(4, GrpcClient::new(16, 1_000)),
        GrpcWireDecoder::new(1_024),
    );
    let mut pending = Vec::new();
    let data = encode_grpc_frame(GrpcCompression::Uncompressed, b"grpc-bulk", 1_024).expect("encode");
    stream.write_all(&data).expect("send data");
    assert_eq!(feed(&mut session, &mut stream, &mut pending), 1);
    assert_eq!(session.session_mut().recv().as_deref(), Some("grpc-control"));
    let headers = build_trailers_only_headers(GrpcStatus::Cancelled, "cancelled");
    let mut wire = String::from("HTTP/2 200\r\n");
    for (name, value) in headers {
        wire.push_str(name);
        wire.push_str(": ");
        wire.push_str(&value);
        wire.push_str("\r\n");
    }
    wire.push_str("\r\n");
    stream.write_all(wire.as_bytes()).expect("send trailers");
    peer.join().expect("peer");
}

#[test]
fn bidirectional_sessions_keep_two_lanes_and_share_cancellation() {
    use orion_contracts::CancellationToken;
    use orion_adapters::BidiSession;
    use orion_transport_grpc::GrpcClient;
    use orion_transport_wss::WssClient;

    let shared = CancellationToken::new();
    let mut wss = BidiSession::<&str, WssClient>::with_cancellation(
        2,
        WssClient::new(4_096, 50, 400, 2),
        shared.clone(),
    );
    let grpc =
        BidiSession::<&str, GrpcClient>::with_cancellation(2, GrpcClient::new(2, 1_000), shared);

    assert!(wss.can_carry(0));
    assert!(grpc.can_carry(0));

    wss.send_data("bulk-1", 0).expect("data lane");
    wss.send_control("control-1", 0).expect("control lane");
    assert_eq!(wss.recv(), Some("control-1"));
    assert_eq!(wss.recv(), Some("bulk-1"));

    grpc.cancel();
    assert!(wss.is_cancelled());
    assert_eq!(wss.recv(), None);
    assert!(wss.send_control("blocked", 0).is_err());
    assert_eq!(wss.drain(), Vec::<&str>::new());
}

#[test]
fn exhausted_carriers_refuse_bidirectional_traffic() {
    use orion_adapters::{BidiCarrier, BidiSession};
    use orion_transport_grpc::GrpcClient;
    use orion_transport_wss::WssClient;

    let mut client = WssClient::new(4_096, 50, 400, 1);
    assert!(client.next_reconnect_delay_ms().is_some());
    assert!(client.next_reconnect_delay_ms().is_none());
    assert!(!client.can_carry(0));
    let mut session = BidiSession::<&str, _>::new(2, client);
    assert!(session.send_control("blocked", 0).is_err());

    let mut idle = GrpcClient::new(2, 1_000).with_max_connection_idle_ms(100);
    assert!(!idle.can_carry(1_000));
    idle.record_activity(1_000);
    assert!(idle.can_carry(1_000));
    let mut session = BidiSession::<&str, _>::new(
        2,
        GrpcClient::new(2, 1_000).with_max_connection_idle_ms(100),
    );
    assert!(session.send_data("blocked", 1_000).is_err());
}

#[test]
fn grpc_carrier_refreshes_activity_on_every_send() {
    use orion_adapters::BidiSession;
    use orion_transport_grpc::GrpcClient;

    let mut session = BidiSession::<&str, _>::new(
        8,
        GrpcClient::new(2, 1_000).with_max_connection_idle_ms(100),
    );
    for tick in 0..8 {
        session
            .send_control("control", tick * 50)
            .expect("carrier stays usable");
    }
    assert_eq!(session.drain().len(), 8);
}

#[test]
fn lane_precedence_is_deterministic_over_all_masks() {
    use orion_adapters::BidiSession;
    use orion_transport_wss::WssClient;

    for mask in 0_u8..16 {
        let mut session = BidiSession::<&str, _>::new(4, WssClient::new(4_096, 50, 400, 16));
        for index in 0_u8..4 {
            if mask & (1_u8 << index) == 0 {
                session.send_data("bulk", 0).expect("bulk");
            } else {
                session.send_control("control", 0).expect("control");
            }
        }
        let drained = session.drain();
        assert_eq!(drained.len(), 4);
        let first_bulk = drained.iter().position(|item| *item == "bulk");
        let last_control = drained.iter().rposition(|item| *item == "control");
        if let (Some(first), Some(last)) = (first_bulk, last_control) {
            assert!(last < first, "control must precede bulk");
        }
    }
}

#[test]
fn cancellation_stops_drain_with_items_still_queued() {
    use orion_adapters::BidiSession;
    use orion_transport_wss::WssClient;

    let mut session = BidiSession::<&str, _>::new(4, WssClient::new(4_096, 50, 400, 4));
    session.send_data("bulk", 0).expect("bulk");
    session.send_control("control", 0).expect("control");
    session.cancel();
    assert_eq!(session.recv(), None);
    assert_eq!(session.drain(), Vec::<&str>::new());
}

#[cfg(feature = "wss")]
struct Fixed(u64);

#[cfg(feature = "wss")]
impl EntropySource for Fixed {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let bytes = self.0.to_le_bytes();
        for (index, byte) in dest.iter_mut().enumerate() {
            *byte = bytes[index % 8];
        }
    }
}

#[cfg(feature = "wss")]
#[test]
fn reconnect_primitives_are_wired_through_bidi_carrier() {
    use orion_adapters::{BidiCarrier, BidiSession};
    use orion_transport_wss::WssClient;

    let mut client = WssClient::new(4_096, 1_000, 8_000, 4);
    let plain = client.next_reconnect_delay_ms().expect("plain delay");
    client.reset_reconnect();
    let jittered = client
        .next_reconnect_delay_with_jitter_ms(&mut Fixed(7))
        .expect("jittered delay");
    assert_ne!(jittered, plain, "jitter must differ from the plain backoff");
    assert!((750..=1_250).contains(&jittered), "jitter within ±25%");

    let mut session = BidiSession::<&str, _>::new(4, client);
    assert!(session.can_carry(0), "fresh carrier has no stale heartbeat");
    assert!(!session.carrier().has_reconnect_heartbeat());
    session.send_data("ping", 1_000).expect("activity recorded");
    assert!(session.carrier().has_reconnect_heartbeat());
    assert!(!session.carrier().reconnect_is_stale(2_000));

    session.carrier_mut().note_reconnect_breaker();
    assert!(!session.can_carry(2_000), "open breaker freezes budget");
    session.carrier_mut().reset_reconnect();
    assert!(session.can_carry(2_000), "closed breaker restores budget");
    assert!(!session.carrier().reconnect_is_stale(2_000));
}
