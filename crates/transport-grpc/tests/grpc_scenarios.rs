//! Scenario, adversarial, and 1,000-case property tests for `orion-transport-grpc`.

use std::collections::BTreeMap;

use orion_contracts::test_util::Xoshiro256StarStar;
use orion_contracts::{
    CallContext, CancellationToken, CorrelationId, FieldDescriptor, OutboundGrpcPort, Presence,
    PrimitiveKind, ProjectionRole, ReadConsistency, SchemaDescriptor, SchemaNode, Sensitivity,
    TenantScope, UnknownFieldsPolicy,
};
use orion_transport_grpc::{
    DEFAULT_MAX_GRPC_MESSAGE_BYTES, GrpcClient, GrpcCompression, GrpcHttpProtocol, GrpcInterceptor,
    GrpcReflectionRegistry, GrpcStatus, GrpcStream, GrpcStreamMode, LocalGrpcTransport,
    MAX_BIN_METADATA_BYTES, TraceparentInterceptor, WireGateway, build_trailers_only_headers,
    decode_grpc_frame, decode_grpc_gzip_frame, decode_status_details_bin, encode_grpc_frame,
    encode_grpc_gzip_frame, encode_status_details_bin, parse_grpc_timeout_ms, reject_http1_grpc,
    render_proto_package, validate_grpc_metadata,
};
use orion_wire::WireStatus;

static ID_NODE: SchemaNode = SchemaNode::Primitive(PrimitiveKind::Uuid);
static FIELDS: &[FieldDescriptor] = &[FieldDescriptor {
    name: "orderId",
    alias: None,
    schema: &ID_NODE,
    presence: Presence::Required,
    sensitivity: Sensitivity::Normal,
    constraints: &[],
    default_value: None,
    min_role: ProjectionRole::Public,
}];
static ORDER_SCHEMA: SchemaDescriptor = SchemaDescriptor {
    name: "OrderDto",
    fields: FIELDS,
    unknown_fields: UnknownFieldsPolicy::Reject,
};

#[test]
fn all_17_statuses_trailers_only_compression_and_proto() {
    for code in 0..=16_u8 {
        let st = GrpcStatus::from_u8(code).expect("valid status");
        assert_eq!(st.as_u8(), code);
    }
    assert_eq!(GrpcStatus::from_u8(17), None);

 // invalid compression flag 0x02 rejected.
    let bad_flag = [0x02_u8, 0, 0, 0, 1, 0xaa];
    assert_eq!(
        decode_grpc_frame(&bad_flag, DEFAULT_MAX_GRPC_MESSAGE_BYTES),
        Err(GrpcStatus::InvalidArgument)
    );

 // Bounded gzip compression roundtrip.
    let gz_frame = encode_grpc_gzip_frame(b"hello grpc compression", 4_096).expect("gz");
    assert_eq!(
        decode_grpc_gzip_frame(&gz_frame, 4_096).expect("ungz"),
        b"hello grpc compression"
    );

 // *-bin > 8 KiB rejected, H1 rejected, Trailers-Only built.
    let big_bin = vec![0_u8; MAX_BIN_METADATA_BYTES + 1];
    assert_eq!(
        validate_grpc_metadata(&[("trace-bin", &big_bin)]),
        Err(GrpcStatus::ResourceExhausted)
    );
    assert_eq!(reject_http1_grpc(GrpcHttpProtocol::Http1), Err(GrpcStatus::InvalidArgument));
    assert!(reject_http1_grpc(GrpcHttpProtocol::Http2).is_ok());

    let trailers = build_trailers_only_headers(GrpcStatus::PermissionDenied, "denied");
    assert_eq!(trailers[1].1, "7");

    let details = encode_status_details_bin(GrpcStatus::FailedPrecondition, "bad state").expect("bin");
    assert_eq!(
        decode_status_details_bin(&details).expect("decode"),
        (GrpcStatus::FailedPrecondition, String::from("bad state"))
    );

    let proto = render_proto_package("orion.v1", "Orders", &[&ORDER_SCHEMA]);
    assert!(proto.contains("message OrderDto"));
    assert!(proto.contains("service Orders"));
}

#[test]
fn streaming_half_close_reflection_and_client_idle() {
    let cancel = CancellationToken::new();
    let mut stream = GrpcStream::new(GrpcStreamMode::BidiStream, cancel);
    stream.push_inbound(b"req-1".to_vec()).expect("push");
    stream.half_close();
    assert!(stream.is_half_closed());
    assert_eq!(stream.push_inbound(b"req-2".to_vec()), Err(GrpcStatus::FailedPrecondition));
    stream.reset_stream();
    assert_eq!(stream.push_outbound(b"resp".to_vec()), Err(GrpcStatus::Cancelled));

    assert_eq!(parse_grpc_timeout_ms("5S"), Ok(5_000));
    assert_eq!(parse_grpc_timeout_ms("250m"), Ok(250));
    assert!(parse_grpc_timeout_ms("bad").is_err());

    let mut md = BTreeMap::new();
    md.insert(
        String::from("traceparent"),
        String::from("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
    );
    TraceparentInterceptor
        .on_metadata("/orion.v1.Orders/Create", &mut md)
        .expect("valid traceparent");

    let mut refl = GrpcReflectionRegistry::new();
    refl.register_service("orion.v1.Orders");
    assert_eq!(refl.list_services(), &[String::from("orion.v1.Orders")]);

    let mut client = GrpcClient::new(2, 1_000).with_max_connection_idle_ms(500);
    client.update_endpoints(vec![String::from("10.0.0.1:50051")]);
    client.update_endpoints(Vec::new());
    assert_eq!(client.endpoints().len(), 1);
    client.allow_method("/orion.v1.Orders/Create", 100).expect("allow");
    assert!(!client.is_idle_expired(400));
    assert!(client.is_idle_expired(600));

    let transport = LocalGrpcTransport::default();
    let ctx = CallContext::new(
        TenantScope::Global,
        CorrelationId::default(),
        CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Public,
    );
    let mut f = core::pin::pin!(transport.invoke_unary(
        &ctx,
        orion_contracts::OperationCall {
            operation: String::from("/orion.v1.Orders/Create"),
            payload: b"ok".to_vec(),
            metadata: md,
        },
    ));
    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
    let std::task::Poll::Ready(res) = f.as_mut().poll(&mut cx) else {
        panic!("expected ready future");
    };
    assert_eq!(res.expect("unary").payload, b"ok");
}

#[test]
fn property_1000_cases_wire_status_preservation_and_framing() {
    let mut rng = Xoshiro256StarStar::from_env_or_default(0xE228_0001);
    let wire_statuses = [
        WireStatus::Ok,
        WireStatus::Cancelled,
        WireStatus::Unknown,
        WireStatus::InvalidArgument,
        WireStatus::DeadlineExceeded,
        WireStatus::NotFound,
        WireStatus::AlreadyExists,
        WireStatus::PermissionDenied,
        WireStatus::ResourceExhausted,
        WireStatus::FailedPrecondition,
        WireStatus::Aborted,
        WireStatus::OutOfRange,
        WireStatus::Unimplemented,
        WireStatus::Internal,
        WireStatus::Unavailable,
        WireStatus::DataLoss,
        WireStatus::Unauthenticated,
    ];
    for (idx, st) in wire_statuses.iter().enumerate() {
        let mapped = WireGateway::map_wire_to_grpc(*st);
        assert_eq!(usize::from(mapped.as_u8()), idx);
    }

    for _ in 0..1_000 {
        let len = usize::try_from(rng.gen_u64_below(256)).unwrap_or(0);
        let payload = vec![0x7a_u8; len];
        let frame = encode_grpc_frame(GrpcCompression::Uncompressed, &payload, 1_024).expect("enc");
        let (comp, dec) = decode_grpc_frame(&frame, 1_024).expect("dec");
        assert!(!comp);
        assert_eq!(dec, payload.as_slice());
    }
}

#[test]
fn grpc_mtls_alpn_h2_and_client_cert_enforcement() {
    use orion_transport_grpc::GrpcTlsConfig;

    let mut bad_cfg = GrpcTlsConfig::new(b"CERT".to_vec(), b"KEY".to_vec());
    bad_cfg.require_client_cert = true;
    assert_eq!(bad_cfg.validate(), Err(GrpcStatus::FailedPrecondition));

    let mtls = GrpcTlsConfig::new(b"CERT".to_vec(), b"KEY".to_vec())
        .with_client_ca(b"CA_BUNDLE".to_vec());
    assert!(mtls.validate().is_ok());

    assert_eq!(
        mtls.verify_peer(Some("http/1.1"), Some("CN=svc-a"), Some(&"a".repeat(64))),
        Err(GrpcStatus::FailedPrecondition)
    );
    assert_eq!(
        mtls.verify_peer(Some("h2"), None, Some(&"a".repeat(64))),
        Err(GrpcStatus::Unauthenticated)
    );
    assert_eq!(
        mtls.verify_peer(Some("h2"), Some("CN=svc-a"), Some("short")),
        Err(GrpcStatus::Unauthenticated)
    );
    let peer = mtls
        .verify_peer(Some("h2"), Some("CN=svc-a"), Some(&"AB".repeat(32)))
        .expect("verified")
        .expect("peer identity");
    assert_eq!(peer.subject, "CN=svc-a");
    assert_eq!(peer.fingerprint_sha256, "ab".repeat(32));
}

#[test]
fn touch_never_moves_last_activity_backwards() {
    let mut client = GrpcClient::new(2, 1_000).with_max_connection_idle_ms(100);
    client.touch(500);
    client.touch(100);
    assert!(!client.is_idle_expired(550));
    client.touch(700);
    assert!(!client.is_idle_expired(750));
    assert!(client.is_idle_expired(850));

    client
        .allow_method("/orion.v1.Probe/Check", 900)
        .expect("method allowed");
    client
        .allow_method("/orion.v1.Probe/Check", 800)
        .expect("method allowed");
    assert!(!client.is_idle_expired(950));
}
