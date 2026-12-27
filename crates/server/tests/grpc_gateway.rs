//! gRPC framing, interceptors, deadlines, wire gateways, and bounded transports.

use std::collections::BTreeMap;
use orion_auth::{AuthRouter, CredentialSource};
use orion_contracts::test_util::SyntheticClock;
use orion_contracts::{CancellationToken, PeerCredentials, Priority, ProtocolVersion, UnknownFieldsPolicy, FieldDescriptor, Presence, PrimitiveKind, ProjectionRole, SchemaDescriptor, SchemaNode, Sensitivity};
use orion_adapters::{GatewayOperation, WireGateway}; use orion_mux::{DatagramProtocolAdapter, MatchPriority, UdpAntiAmplificationGuard, UdpEchoAdapter};
use orion_runtime::TwoLaneQueue;
use orion_security::TrustedCidrs;
use orion_transport_grpc::{GrpcClient, GrpcInterceptor, GrpcStatus, TraceparentInterceptor, GrpcPeerIdentity, GrpcTlsConfig, translate_json_to_tlv, translate_tlv_to_json, GrpcCompression, GrpcHttpProtocol, GrpcStream, GrpcStreamMode, build_trailers_only_headers, decode_grpc_frame, decode_status_details_bin, encode_grpc_frame, encode_status_details_bin, parse_grpc_timeout_ms, reject_http1_grpc, validate_grpc_metadata, DEFAULT_MAX_GRPC_MESSAGE_BYTES, MAX_BIN_METADATA_BYTES, fuzz_parse_gateway, fuzz_parse_grpc};
use orion_transport_wss::{WssClient, WssFrameCodec, WssOpcode, WssRole};
use orion_wire::{append_crc32c, cobs_decode, cobs_encode, Envelope, FrameClass, WireStatus};
use orion_transport_grpc::gateway::GatewayRejectCode;

static U64_NODE: SchemaNode = SchemaNode::Primitive(PrimitiveKind::U64);

fn wire_frame(env: &Envelope<'_>) -> Vec<u8> {
    let mut raw = vec![0_u8; Envelope::HEADER_LEN + 4 + env.payload.len()];
    let n = env.encode(&mut raw).expect("encode");
    let total = append_crc32c(&mut raw, n).expect("crc");
    let mut out = vec![0_u8; total + 16];
    let c = cobs_encode(&raw[..total], &mut out).expect("cobs");
    out[c] = 0; out.truncate(c + 1); out
}

#[test]
fn grpc_per_method_breaker_and_traceparent() {
    let mut client = GrpcClient::new(2, 1_000); client.update_endpoints(vec![String::from("https://orchestrator.internal")]);
    assert_eq!(client.endpoints(), &[String::from("https://orchestrator.internal")], "endpoint list");
    let (a, b) = ("/svc/Run", "/svc/Ping"); client.allow_method(a, 0).expect("a open");
    client.record_status(a, GrpcStatus::Internal, 10); client.record_status(a, GrpcStatus::Internal, 20);
    assert_eq!(client.allow_method(a, 30), Err(GrpcStatus::Unavailable), "a tripped"); client.allow_method(b, 30).expect("b unaffected");
    assert!(!client.is_idle_expired(30), "connection still fresh");
    let mut metadata = BTreeMap::new();
    metadata.insert(String::from("traceparent"), String::from("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"));
    assert!(TraceparentInterceptor.on_metadata(a, &mut metadata).is_ok(), "valid traceparent");
    metadata.insert(String::from("traceparent"), String::from("malformed"));
    assert_eq!(TraceparentInterceptor.on_metadata(a, &mut metadata), Err(GrpcStatus::InvalidArgument), "malformed traceparent");
}

#[test]
fn wire_gateway_and_udp_adapter() {
    let mut gateway = WireGateway::new(128, ProtocolVersion::CURRENT);
    gateway.register_op(2, 3, GatewayOperation { grpc_path: String::from("/orion.v1.Echo/Ping"), device_mtu: 128 });
    let filtered = gateway.filter_metadata(&[(String::from("x-request-id"), String::from("a")), (String::from("secret"), String::from("b"))]);
    assert_eq!(filtered, vec![(String::from("x-request-id"), String::from("a"))], "header whitelist");
    assert_eq!(WireGateway::map_wire_to_grpc(WireStatus::DeadlineExceeded), GrpcStatus::DeadlineExceeded, "status mapping");
    assert_eq!(WireGateway::truncate_utf8_safe("abcdef", 3), "abc", "safe truncation");
    let adapter = UdpEchoAdapter::default(); assert_eq!(adapter.matches_datagram(b"ORION-UDP x"), MatchPriority::Dedicated, "udp preface detected");
    let response = adapter.handle_datagram(b"ORION-UDP x").expect("handled").expect("ok"); assert_eq!(response, b"ORION-ACK x", "udp echo reply");
    let mut quota = UdpAntiAmplificationGuard::new(2); quota.record_rx("10.0.0.9", 100); quota.try_tx("10.0.0.9", 200).expect("within quota");
    assert!(quota.try_tx("10.0.0.9", 1).is_err(), "quota enforced");
}

#[test]
fn bidi_grpc_wss_and_two_lane_cancellation() {
    let mut grpc = GrpcClient::new(2, 1_000); grpc.allow_method("/svc/Stream", 0).expect("stream open");
    let mut wss = WssClient::new(4_096, 10, 100, 3); assert_eq!(wss.next_reconnect_delay_ms(), Some(10), "wss backoff");
    let mut queue = TwoLaneQueue::new(2); queue.push(Priority::Control, "ack").expect("control"); queue.push(Priority::Bulk, "chunk").expect("data");
    let cancel = CancellationToken::new(); assert!(!cancel.is_cancelled(), "token starts live"); cancel.cancel(); assert!(cancel.is_cancelled(), "cooperative cancel issued");
    assert_eq!((queue.pop(), queue.pop()), (Some("ack"), Some("chunk")), "lane priority order");
}

#[test]
fn udp_grpc_and_wss_bounded_transports() {
    let mut guard = UdpAntiAmplificationGuard::new(2); guard.record_rx("192.0.2.7", 200); guard.try_tx("192.0.2.7", 400).expect("allowed");
    assert!(guard.try_tx("192.0.2.7", 1).is_err(), "amplification blocked");
    let mut grpc = GrpcClient::new(1, 100); grpc.allow_method("/stream/Audio", 0).expect("bidi open"); assert!(UdpEchoAdapter::default().max_datagram_size() > 0, "mtu bound advertised");
    let server = WssFrameCodec::new(WssRole::Server, 4_096); let close = WssClient::new(4_096, 10, 100, 3).encode_close_going_away([1, 2, 3, 4]);
    let (frame, _) = server.decode(&close).expect("decode close"); assert_eq!(frame.opcode, WssOpcode::Close, "wss close frame");
}

#[test]
fn mtls_peer_identity_and_trusted_cidrs() {
    let config = GrpcTlsConfig::new(b"cert".to_vec(), b"key".to_vec()).with_client_ca(b"ca".to_vec()); config.validate().expect("material");
    let fp = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
    let peer: GrpcPeerIdentity = config.verify_peer(Some("h2"), Some("CN=ledger"), Some(fp)).expect("verify").expect("identity");
    assert_eq!(peer.subject, "CN=ledger"); assert_eq!(peer.fingerprint_sha256, fp);
    assert_eq!(config.verify_peer(Some("h2"), None, Some(fp)), Err(GrpcStatus::Unauthenticated));
    let cidrs = TrustedCidrs::<64>::try_from(&["10.0.0.0/8"][..]).expect("cidr"); assert!(cidrs.allows("10.1.2.3".parse().expect("ip"))); assert!(!cidrs.allows("203.0.113.9".parse().expect("ip")));
    let pinned = AuthRouter::new(vec![CredentialSource::Bearer]).with_expected_peer(PeerCredentials { uid: 1, gid: 2, pid: Some(3) });
    assert!(pinned.check_peer(&PeerCredentials { uid: 1, gid: 2, pid: Some(3) }).is_ok());
}

#[test]
fn wire_gateway_shares_schema_with_json() {
    static FIELDS: &[FieldDescriptor] = &[FieldDescriptor { name: "id", alias: None, schema: &U64_NODE, presence: Presence::Required, sensitivity: Sensitivity::Normal, constraints: &[], default_value: None, min_role: ProjectionRole::Public }];
    static SCHEMA: SchemaDescriptor = SchemaDescriptor { name: "Ping", fields: FIELDS, unknown_fields: UnknownFieldsPolicy::Reject };
    let tlv = translate_json_to_tlv(br#"{"id":7}"#, &SCHEMA).expect("encode"); assert_ne!(tlv, Vec::new());
    assert_eq!(translate_tlv_to_json(&tlv, &SCHEMA).expect("decode"), br#"{"id":7}"#);
    assert_eq!(translate_json_to_tlv(br#"{"unknown":1}"#, &SCHEMA), Err(GrpcStatus::InvalidArgument));
}

#[test]
fn grpc_frames_metadata_and_bad_flag() {
    let frame = encode_grpc_frame(GrpcCompression::Uncompressed, b"hello grpc", 4_096).expect("frame");
    assert_eq!(decode_grpc_frame(&frame, 4_096).expect("decode"), (false, &b"hello grpc"[..]));
    assert_eq!(decode_grpc_frame(&[0x02_u8, 0, 0, 0, 1, 0xaa], 4_096), Err(GrpcStatus::InvalidArgument));
    assert_eq!(validate_grpc_metadata(&[("trace-bin", &vec![0_u8; 8_193])]), Err(GrpcStatus::ResourceExhausted)); }

#[test]
fn grpc_deadline_reset_and_cancellation() {
    assert_eq!(parse_grpc_timeout_ms("400m").expect("timeout"), 400);
    assert_eq!(parse_grpc_timeout_ms("nonsense"), Err(GrpcStatus::InvalidArgument));
    let token = CancellationToken::new();
    let mut stream = GrpcStream::new(GrpcStreamMode::BidiStream, token.clone());
    stream.push_inbound(b"one".to_vec()).expect("inbound"); assert_eq!(stream.drain_inbound().len(), 1);
    stream.reset_stream(); token.cancel(); assert!(token.is_cancelled()); }

#[test]
fn trailers_status_and_binary_details() {
    for code in 0..=16_u8 { assert_eq!(GrpcStatus::from_u8(code).expect("status").as_u8(), code); }
    assert_eq!(GrpcStatus::from_u8(17), None);
    let trailers = build_trailers_only_headers(GrpcStatus::PermissionDenied, "denied"); assert_eq!(trailers[1].1, "7");
    let details = encode_status_details_bin(GrpcStatus::FailedPrecondition, "bad state").expect("encode");
    assert_eq!(decode_status_details_bin(&details).expect("decode"), (GrpcStatus::FailedPrecondition, String::from("bad state")));
    assert_eq!(reject_http1_grpc(GrpcHttpProtocol::Http1), Err(GrpcStatus::InvalidArgument)); }

#[test]
fn wire_gateway_drips_uplink_and_replies() {
    let mut gateway = WireGateway::new(512, ProtocolVersion::CURRENT);
    gateway.register_op(1, 1, GatewayOperation { grpc_path: String::from("/orion.v1.Echo/Ping"), device_mtu: 256 });
    let env = Envelope { version: Envelope::VERSION_1, class: FrameClass::Request, priority: Priority::Emergency, extra_flags: 0, status: WireStatus::Ok, correlation_id: 99, service_id: 1, method_id: 1, deadline_ms: 0, proto_version: ProtocolVersion::CURRENT, payload: b"ping" };
    let wire = wire_frame(&env); let mut reply = None;
    for byte in wire.iter().map(|v| [*v]) { if let Some(frame) = gateway.process_uplink_chunk(&byte, 10, |_, body| { assert_eq!(body, b"ping"); Ok(b"pong".to_vec()) }).expect("drip") { reply = Some(frame); } }
    let frame = reply.expect("reply"); let mut decoded = vec![0_u8; frame.len()];
    let len = cobs_decode(&frame[..frame.len() - 1], &mut decoded).expect("cobs");
    assert_eq!(Envelope::decode_framed_crc32c(&decoded[..len], ProtocolVersion::CURRENT).expect("env").payload, b"pong"); }

#[test]
fn gateway_enforces_device_mtu_and_rx_cap() {
    let mut gateway = WireGateway::new(128, ProtocolVersion::CURRENT);
    gateway.register_op(1, 1, GatewayOperation { grpc_path: String::from("/orion.v1.Echo/Ping"), device_mtu: 64 });
    let env = Envelope { version: Envelope::VERSION_1, class: FrameClass::Request, priority: Priority::Normal, extra_flags: 0, status: WireStatus::Ok, correlation_id: 1, service_id: 1, method_id: 1, deadline_ms: 0, proto_version: ProtocolVersion::CURRENT, payload: b"ping" };
    let wire = wire_frame(&env);
    assert_eq!(gateway.process_uplink_chunk(&wire, 10, |_,_| Ok(vec![0x55; 65])), Err(GrpcStatus::ResourceExhausted));
    assert!(gateway.process_uplink_chunk(&vec![0x22_u8; 256], 10, |_,_| Ok(Vec::new())).is_err()); }

#[test]
fn monotonic_clock_drives_deadlines() {
    assert_eq!(parse_grpc_timeout_ms("1500m").expect("deadline"), 1_500);
    let clock = SyntheticClock::new(1_500);
    let env = Envelope { version: Envelope::VERSION_1, class: FrameClass::Request, priority: Priority::Normal, extra_flags: 0, status: WireStatus::Ok, correlation_id: 1, service_id: 1, method_id: 1, deadline_ms: 500, proto_version: ProtocolVersion::CURRENT, payload: b"cmd" };
    assert!(env.is_stale_with_clock(&clock, 1_000)); assert!(!env.is_stale_with_clock(&clock, 1_100));
    let mut gateway = WireGateway::new(256, ProtocolVersion::CURRENT);
    gateway.register_op(1, 1, GatewayOperation { grpc_path: String::from("/orion.v1.Echo/Ping"), device_mtu: 128 });
    assert_eq!(gateway.process_uplink_chunk(&wire_frame(&env), 600, |_,_| Ok(Vec::new())), Err(GrpcStatus::DeadlineExceeded)); }

#[test]
fn grpc_interceptors_isolate_per_method_breakers() {
    use orion_transport_grpc::{GrpcClient, GrpcStatus};
    let mut c = GrpcClient::new(2, 1_000);
    for t in [10_u64, 20, 30] { c.allow_method("/orion.v1.Auth/Verify", t).expect("4xx ignored"); c.record_status("/orion.v1.Auth/Verify", GrpcStatus::InvalidArgument, t); }
    c.allow_method("/orion.v1.Auth/Verify", 40).expect("still closed");
    c.record_status("/orion.v1.Auth/Verify", GrpcStatus::Unavailable, 100); c.record_status("/orion.v1.Auth/Verify", GrpcStatus::Unavailable, 110);
    assert_eq!(c.allow_method("/orion.v1.Auth/Verify", 200), Err(GrpcStatus::Unavailable));
    c.allow_method("/orion.v1.Health/Check", 200).expect("other method healthy");
}

#[test]
fn grpc_resolver_ignores_empty_lists_and_expires_idle() {
    use orion_transport_grpc::GrpcClient;
    let mut c = GrpcClient::new(2, 1_000).with_max_connection_idle_ms(500);
    c.update_endpoints(vec![String::from("10.0.0.1:50051")]); c.update_endpoints(Vec::new());
    assert_eq!(c.endpoints().len(), 1); c.allow_method("/orion.v1.Orders/Create", 100).expect("allowed");
    assert!(!c.is_idle_expired(400)); assert!(c.is_idle_expired(600));
}

#[test] fn grpc_four_mib_and_bin_metadata_ceiling() {
 assert_eq!(DEFAULT_MAX_GRPC_MESSAGE_BYTES, 4 * 1024 * 1024, "4 MiB limit"); assert!(encode_grpc_frame(GrpcCompression::Uncompressed, &[0_u8; 5], 4).is_err(), "oversized frame rejected");
 assert_eq!(encode_grpc_frame(GrpcCompression::Uncompressed, b"ok", 4).expect("frame").len(), 7, "5-byte header plus payload"); let big = [0_u8; MAX_BIN_METADATA_BYTES + 1];
 assert_eq!(validate_grpc_metadata(&[("trace-bin", &big)]), Err(GrpcStatus::ResourceExhausted), "bin metadata capped"); assert!(validate_grpc_metadata(&[("trace-bin", &big[..MAX_BIN_METADATA_BYTES])]).is_ok(), "cap is inclusive");
}

#[test] fn gateway_reject_codes_map_to_grpc_status() {
 assert_eq!((GatewayRejectCode::G07.code(), GatewayRejectCode::G09.code(), GatewayRejectCode::G11.code(), GatewayRejectCode::G12.code(), GatewayRejectCode::G14.code()), (7, 9, 11, 12, 14), "stable reject codes");
 assert_eq!(GatewayRejectCode::G07.status(), GrpcStatus::InvalidArgument, "G07 invalid argument"); assert_eq!(GatewayRejectCode::G09.status(), GrpcStatus::Cancelled, "G09 cancelled");
 for code in [GatewayRejectCode::G11, GatewayRejectCode::G12, GatewayRejectCode::G14] { assert_eq!(code.status(), GrpcStatus::ResourceExhausted, "capacity code exhausts"); }
 let mut mux = orion_transport_grpc::GatewayMux::new(1); mux.admit(1, orion_contracts::Priority::Normal).expect("first");
 assert_eq!(mux.admit(2, orion_contracts::Priority::Normal).expect_err("full"), GrpcStatus::ResourceExhausted, "G11 surfaced");
}

#[test] fn grpc_and_gateway_fuzz_entries() {
 fuzz_parse_grpc(&[0xff, 0x00, 0x00, 0x00, 0x02, b'x']); fuzz_parse_gateway(b"{\"msg\":\"x\"}"); let frame = encode_grpc_frame(GrpcCompression::Uncompressed, b"ok", 64).expect("encode");
 assert_eq!(decode_grpc_frame(&frame, 64).expect("decode").1, b"ok", "grpc frame roundtrip");
}

#[test]
fn wire_gateway_header_caps_are_caller_supplied() {
    let headers = [("x-request-id", "abc"), ("x-request-id", "de"), ("x-tenant-id", "zz")];
    let pairs: Vec<(String, String)> = headers.iter().map(|(k, v)| (String::from(*k), String::from(*v))).collect();

    let counted = WireGateway::new(512, ProtocolVersion::CURRENT).with_max_gateway_headers(1);
    assert_eq!(counted.filter_metadata(&pairs).len(), 1, "count cap keeps one header");

    let byted = WireGateway::new(512, ProtocolVersion::CURRENT).with_max_gateway_header_bytes(8);
    assert!(byted.filter_metadata(&pairs).is_empty(), "byte cap below the first header keeps none");

    let roomy = WireGateway::new(512, ProtocolVersion::CURRENT).with_max_gateway_headers(16).with_max_gateway_header_bytes(1024);
    assert_eq!(roomy.filter_metadata(&pairs).len(), 3, "raised caps admit the same headers");
}
