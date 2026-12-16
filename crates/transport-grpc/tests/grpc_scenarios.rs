//! Scenario, adversarial, and 1,000-case property tests for `orion-transport-grpc`.
use std::collections::BTreeMap;
use orion_codec::{JsonValue, parse_json};
use orion_contracts::test_util::{AtomicClock, Xoshiro256StarStar};
use orion_contracts::{
    CallContext, CancellationToken, CorrelationId, FieldDescriptor, OutboundGrpcPort, Presence,
    PrimitiveKind, ProjectionRole, ReadConsistency, SchemaDescriptor, SchemaNode, Sensitivity,
    TenantScope, UnknownFieldsPolicy,
};
use orion_transport_grpc::{
    DEFAULT_INTERCEPTOR_CHAIN, DEFAULT_MAX_GRPC_MESSAGE_BYTES, GrpcClient, GrpcCompression,
    GrpcHealthService, GrpcHttpProtocol, GrpcInterceptor, GrpcInterceptorChain,
    GrpcReflectionRegistry, GrpcStatus, GrpcStream, GrpcStreamMode, LocalGrpcTransport,
    MAX_BIN_METADATA_BYTES, StatusDetails, TraceparentInterceptor, WireGateway,
    build_trailers_only_headers, decode_grpc_frame, decode_grpc_gzip_frame,
    decode_status_details, decode_status_details_bin, encode_grpc_frame, encode_grpc_gzip_frame,
    encode_status_details, encode_status_details_bin, parse_grpc_timeout_ms, reject_http1_grpc,
    ServiceDescriptor, ServicingStatus, render_proto_package, translate_json_to_tlv,
    translate_tlv_to_json, validate_grpc_metadata,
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
static PRODUCT_SCHEMA: SchemaDescriptor = SchemaDescriptor {
    name: "ProductDto",
    fields: FIELDS,
    unknown_fields: UnknownFieldsPolicy::Reject,
};
static STR_NODE: SchemaNode = SchemaNode::Primitive(PrimitiveKind::Str);
static SEQ_NODE: SchemaNode = SchemaNode::Sequence(&STR_NODE);
static F64_NODE: SchemaNode = SchemaNode::Primitive(PrimitiveKind::F64);
static BYTES_NODE: SchemaNode = SchemaNode::Primitive(PrimitiveKind::Bytes);
static OPT_NODE: SchemaNode = SchemaNode::Option(&STR_NODE);
static NESTED_FIELDS: &[FieldDescriptor] = &[
    FieldDescriptor {
        name: "tags",
        alias: None,
        schema: &SEQ_NODE,
        presence: Presence::Required,
        sensitivity: Sensitivity::Normal,
        constraints: &[],
        default_value: None,
        min_role: ProjectionRole::Public,
    },
    FieldDescriptor {
        name: "ratio",
        alias: None,
        schema: &F64_NODE,
        presence: Presence::Required,
        sensitivity: Sensitivity::Normal,
        constraints: &[],
        default_value: None,
        min_role: ProjectionRole::Public,
    },
    FieldDescriptor {
        name: "raw",
        alias: None,
        schema: &BYTES_NODE,
        presence: Presence::Required,
        sensitivity: Sensitivity::Normal,
        constraints: &[],
        default_value: None,
        min_role: ProjectionRole::Public,
    },
    FieldDescriptor {
        name: "nick",
        alias: None,
        schema: &OPT_NODE,
        presence: Presence::Optional,
        sensitivity: Sensitivity::Normal,
        constraints: &[],
        default_value: None,
        min_role: ProjectionRole::Public,
    },
];
static NESTED_SCHEMA: SchemaDescriptor = SchemaDescriptor {
    name: "NestedDto",
    fields: NESTED_FIELDS,
    unknown_fields: UnknownFieldsPolicy::Reject,
};
#[derive(Debug)]
struct AddHop;
impl GrpcInterceptor for AddHop {
    fn on_metadata(
        &self,
        _method: &str,
        metadata: &mut BTreeMap<String, String>,
    ) -> Result<(), GrpcStatus> {
        metadata.insert(String::from("x-orion-hop"), String::from("1"));
        Ok(())
    }
}
#[derive(Debug)]
struct RequireHop;
impl GrpcInterceptor for RequireHop {
    fn on_metadata(
        &self,
        _method: &str,
        metadata: &mut BTreeMap<String, String>,
    ) -> Result<(), GrpcStatus> {
        if metadata.get("x-orion-hop").map(String::as_str) == Some("1") {
            Ok(())
        } else {
            Err(GrpcStatus::FailedPrecondition)
        }
    }
}
static ADD_HOP: AddHop = AddHop;
static REQUIRE_HOP: RequireHop = RequireHop;
static CLIENT_CHAIN: GrpcInterceptorChain<'static> = GrpcInterceptorChain::new(&[&ADD_HOP, &REQUIRE_HOP]);
static TEST_CLOCK: AtomicClock = AtomicClock::new(1_000);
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
    assert!(proto.contains("rpc OrderDto (OrderDto) returns (OrderDto);"), "typed rpc per schema: {proto}");
    let multi = render_proto_package("orion.v1", "Catalog", &[&ORDER_SCHEMA, &PRODUCT_SCHEMA]);
    assert!(multi.contains("rpc OrderDto (OrderDto) returns (OrderDto);"), "first rpc: {multi}");
    assert!(multi.contains("rpc ProductDto (ProductDto) returns (ProductDto);"), "second rpc: {multi}");
    assert!(multi.contains("message ProductDto"), "second message emitted: {multi}");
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
    let mut rng = Xoshiro256StarStar::from_env_or_default(0x9228_0001);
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
const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<LocalGrpcTransport>();
};
#[test]
fn stream_budget_cardinality_interceptors_and_health_are_enforced() {
    let cancel = CancellationToken::new();
    let unary = GrpcStream::with_budget(GrpcStreamMode::Unary, cancel, 8, 8);
    let mut unary = unary;
    unary.push_inbound(b"req".to_vec()).expect("first");
    assert_eq!(
        unary.push_inbound(b"again".to_vec()),
        Err(GrpcStatus::FailedPrecondition)
    );
    assert_eq!(
        unary.push_outbound(vec![0_u8; 9]),
        Err(GrpcStatus::ResourceExhausted)
    );
    let mut server = GrpcStream::with_budget(
        GrpcStreamMode::ServerStream,
        CancellationToken::new(),
        4,
        64,
    );
    server.push_inbound(b"one".to_vec()).expect("inbound");
    assert_eq!(
        server.push_inbound(b"two".to_vec()),
        Err(GrpcStatus::FailedPrecondition)
    );
    server.push_outbound(b"a".to_vec()).expect("out a");
    server.push_outbound(b"b".to_vec()).expect("out b");
    let mut client = GrpcStream::with_budget(
        GrpcStreamMode::ClientStream,
        CancellationToken::new(),
        4,
        64,
    );
    client.push_inbound(b"one".to_vec()).expect("client in one");
    client.push_inbound(b"two".to_vec()).expect("client in two");
    client.push_outbound(b"reply".to_vec()).expect("client reply");
    assert_eq!(
        client.push_outbound(b"again".to_vec()),
        Err(GrpcStatus::FailedPrecondition)
    );
    let mut bidi = GrpcStream::with_budget(
        GrpcStreamMode::BidiStream,
        CancellationToken::new(),
        2,
        64,
    );
    bidi.push_inbound(b"i1".to_vec()).expect("bidi in 1");
    bidi.push_outbound(b"o1".to_vec()).expect("bidi out 1");
    bidi.push_inbound(b"i2".to_vec()).expect("bidi in 2");
    assert_eq!(
        bidi.push_inbound(b"i3".to_vec()),
        Err(GrpcStatus::ResourceExhausted)
    );
    let mut metadata = BTreeMap::new();
    CLIENT_CHAIN
        .apply("/orion.v1.Orders/Create", &mut metadata)
        .expect("chain");
    assert_eq!(metadata.get("x-orion-hop").map(String::as_str), Some("1"));
    let mut refl = GrpcReflectionRegistry::new();
    refl.register_service("orion.v1.Orders");
    assert_eq!(
        GrpcHealthService::check(&refl, "orion.v1.Orders"),
        ServicingStatus::Serving
    );
    assert_eq!(
        GrpcHealthService::check(&refl, "orion.v1.Missing"),
        ServicingStatus::UnknownService
    );
    refl.register_descriptor(ServiceDescriptor {
        name: String::from("orion.v1.Metrics"),
        methods: vec![String::from("Get")],
    });
    assert_eq!(refl.list_descriptors()[0].methods, vec![String::from("Get")]);
    assert_eq!(
        GrpcHealthService::check(&refl, "orion.v1.Metrics"),
        ServicingStatus::Serving
    );
}
#[test]
fn unary_deadline_overflow_and_status_details_binary_are_exercised() {
    let transport = LocalGrpcTransport::with_clock(&TEST_CLOCK, &DEFAULT_INTERCEPTOR_CHAIN);
    let ctx = CallContext::new(
        TenantScope::Global,
        CorrelationId::default(),
        CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Public,
    );
    let call = |timeout: Option<&str>| orion_contracts::OperationCall {
        operation: String::from("/orion.v1.Orders/Create"),
        payload: b"ok".to_vec(),
        metadata: timeout
            .map(|value| BTreeMap::from([(String::from("grpc-timeout"), String::from(value))]))
            .unwrap_or_default(),
    };
    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
    let mut expired = core::pin::pin!(transport.invoke_unary_at(&ctx, call(Some("5m")), 1_000));
    TEST_CLOCK.advance_ms(10);
    let std::task::Poll::Ready(res) = expired.as_mut().poll(&mut cx) else {
        panic!("expected ready");
    };
    assert_eq!(res.expect_err("deadline").code(), "GRPC_DEADLINE_EXCEEDED");
    let mut zero = core::pin::pin!(transport.invoke_unary(&ctx, call(Some("0S"))));
    let std::task::Poll::Ready(res) = zero.as_mut().poll(&mut cx) else {
        panic!("expected ready");
    };
    assert_eq!(res.expect_err("zero deadline").code(), "GRPC_INVALID_ARGUMENT");
    let mut overflow =
        core::pin::pin!(transport.invoke_unary(&ctx, call(Some("18446744073709551615H"))));
    let std::task::Poll::Ready(res) = overflow.as_mut().poll(&mut cx) else {
        panic!("expected ready");
    };
    assert_eq!(
        res.expect_err("overflow").code(),
        "GRPC_RESOURCE_EXHAUSTED"
    );
    let details = StatusDetails {
        code: 9,
        message: String::from("bad state"),
        details: vec![vec![0xff, 0x00, 0x80], Vec::new()],
    };
    let wire = encode_status_details(&details, MAX_BIN_METADATA_BYTES).expect("encode details");
    assert_eq!(
        decode_status_details(&wire, MAX_BIN_METADATA_BYTES).expect("decode details"),
        details
    );
    for code in 0..=16_u8 {
        let status = GrpcStatus::from_u8(code).expect("status");
        assert_eq!(build_trailers_only_headers(status, "x")[1].1, code.to_string());
    }
    for raw in 0..=255_u8 {
        if let Ok(wire_status) = orion_wire::WireStatus::from_u8(raw) {
            let mapped = WireGateway::map_wire_to_grpc(wire_status);
            assert!(GrpcStatus::from_u8(mapped.as_u8()).is_some());
        }
    }
}
#[test]
fn gateway_schema_roundtrips_sequence_float_bytes_and_optional() {
    let input = br#"{"tags":["a","b"],"ratio":1.5,"raw":"00ff","nick":null}"#;
    let tlv = translate_json_to_tlv(input, &NESTED_SCHEMA).expect("encode");
    let json = translate_tlv_to_json(&tlv, &NESTED_SCHEMA).expect("decode");
    let parsed = parse_json(core::str::from_utf8(&json).expect("utf8")).expect("json");
    let JsonValue::Object(fields) = parsed else {
        panic!("expected object");
    };
    assert!(matches!(fields.get("tags"), Some(JsonValue::Array(items)) if items.len() == 2));
    assert_eq!(fields.get("ratio"), Some(&JsonValue::Float(1.5)));
    assert_eq!(fields.get("raw").and_then(|v| match v { JsonValue::String(s) => Some(s.as_str()), _ => None }), Some("00ff"));
    assert!(!fields.contains_key("nick"));
}
#[test]
fn property_1000_cases_nested_schema_roundtrip() {
    let mut rng = Xoshiro256StarStar::from_env_or_default(0x9228_0002);
    for idx in 0..1_000_u64 {
        let ratio = format!("{:.3}", f64::from(u32::try_from(idx % 1_000).unwrap_or(0)) / 1_000.0)
            .parse::<f64>()
            .expect("finite ratio");
        let count = usize::try_from(rng.gen_u64_below(4)).unwrap_or(0);
        let tags: Vec<String> = (0..count).map(|i| format!("tag-{i}")).collect();
        let joined = tags
            .iter()
            .map(|tag| format!("\"{tag}\""))
            .collect::<Vec<_>>()
            .join(",");
        let json = format!("{{\"tags\":[{joined}],\"ratio\":{ratio:.3},\"raw\":\"00ff\"}}");
        let tlv = translate_json_to_tlv(json.as_bytes(), &NESTED_SCHEMA).expect("encode");
        let out = translate_tlv_to_json(&tlv, &NESTED_SCHEMA).expect("decode");
        let parsed = parse_json(core::str::from_utf8(&out).expect("utf8")).expect("json");
        let JsonValue::Object(fields) = parsed else {
            panic!("expected object");
        };
        let actual_ratio = match fields.get("ratio").expect("ratio") {
            JsonValue::Float(value) => *value,
            JsonValue::Integer(value) => f64::from(i32::try_from(*value).unwrap_or(0)),
            other => panic!("unexpected ratio: {other:?}"),
        };
        assert_eq!(actual_ratio, ratio);
        let observed_tags = match fields.get("tags") {
            Some(JsonValue::Array(items)) => items.len(),
            Some(JsonValue::String(_)) => 1,
            _ => 0,
        };
        assert_eq!(observed_tags, count);
    }
}

