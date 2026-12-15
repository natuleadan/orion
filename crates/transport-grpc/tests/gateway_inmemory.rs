//! In-memory wire <-> gRPC gateway verification: schema translation, 17x17 status mapping,
//! multiplexing backpressure, credit flow control, deadline propagation, and MTU bounds.

use orion_contracts::test_util::SyntheticClock;
use orion_contracts::{
    CancellationToken, FieldDescriptor, PrimitiveKind, Priority, ProjectionRole, ProtocolVersion,
    SchemaDescriptor, SchemaNode, Sensitivity, UnknownFieldsPolicy,
};
use orion_transport_grpc::{
    CreditFlowController, GatewayMux, GatewayOperation, GrpcInterceptor, GrpcInterceptorChain,
    GrpcStatus, WireGateway, translate_json_to_tlv, translate_tlv_to_json,
};
use orion_wire::{
    Envelope, FrameClass, WireStatus, append_crc32c, cobs_decode, cobs_encode,
};

fn make_wire_frame(env: &Envelope<'_>) -> Vec<u8> {
    let mut raw = vec![0_u8; Envelope::HEADER_LEN + 4 + env.payload.len()];
    let n = env.encode(&mut raw).expect("encode env");
    let total = append_crc32c(&mut raw, n).expect("crc");
    let mut out = vec![0_u8; total + 16];
    let c_len = cobs_encode(&raw[..total], &mut out).expect("cobs");
    out[c_len] = 0x00;
    out.truncate(c_len + 1);
    out
}

#[test]
fn gateway_matrix_drip_noise_mtu_cancel_clock_and_utf8_truncation() {
    let mut gw = WireGateway::new(512, ProtocolVersion::CURRENT);
    gw.register_op(
        1,
        1,
        GatewayOperation {
            grpc_path: String::from("/orion.v1.Echo/Ping"),
            device_mtu: 256,
        },
    );

    let req = Envelope {
        version: Envelope::VERSION_1,
        class: FrameClass::Request,
        priority: Priority::Emergency,
        extra_flags: 0,
        status: WireStatus::Ok,
        correlation_id: 99,
        service_id: 1,
        method_id: 1,
        deadline_ms: 500,
        proto_version: ProtocolVersion::CURRENT,
        payload: b"ping",
    };
    let wire_req = make_wire_frame(&req);

 // COBS zero noise + bidirectional 1-byte drip
    gw.process_uplink_chunk(&[0x00, 0x00], 10, |_p, _b| Ok(vec![]))
        .expect("noise");
    let clock = SyntheticClock::new(1_100);
    let tok = CancellationToken::new();
    let headers = vec![
        (String::from("x-request-id"), String::from("r1")),
        (String::from("x-internal-secret"), String::from("leak")),
    ];
    let mut resp_wire = None;
    for &b in &wire_req {
        if let Some(r) = gw
            .process_uplink_with_clock(&[b], &clock, 1_000, &headers, Some(&tok), |meta, body| {
                assert_eq!(meta.grpc_path, "/orion.v1.Echo/Ping");
                assert_eq!(meta.priority, Priority::Emergency);
                assert_eq!(meta.grpc_timeout.as_deref(), Some("400m"));
                assert_eq!(meta.headers.len(), 1);
                assert_eq!(body, b"ping");
                Ok(b"pong".to_vec())
            })
            .expect("drip")
        {
            resp_wire = Some(r);
        }
    }
    let resp_bytes = resp_wire.expect("response");
    let mut dec = vec![0_u8; resp_bytes.len()];
    let raw_len = cobs_decode(&resp_bytes[..resp_bytes.len() - 1], &mut dec).expect("cobs dec");
    let env_resp = Envelope::decode_framed_crc32c(&dec[..raw_len], ProtocolVersion::CURRENT)
        .expect("resp");
    assert_eq!(env_resp.payload, b"pong");
    assert_eq!(env_resp.priority, Priority::Emergency);

 // Overflow recovery: frame > rx_cap (512) emits ResourceExhausted, then next valid frame succeeds.
    let oversized = vec![0x22_u8; 700];
    assert_eq!(
        gw.process_uplink_chunk(&oversized, 10, |_p, _b| Ok(vec![])),
        Err(GrpcStatus::ResourceExhausted)
    );
    assert!(
        gw.process_uplink_chunk(&[0x00], 10, |_p, _b| Ok(vec![]))
            .is_ok()
    );

    // Downlink exceeds 256 B device MTU boundary.
    assert_eq!(
        gw.process_uplink_chunk(&wire_req, 10, |_p, _b| Ok(vec![0x55; 257])),
        Err(GrpcStatus::ResourceExhausted)
    );
}

#[derive(Debug)]
struct AddHop;

impl GrpcInterceptor for AddHop {
    fn on_metadata(
        &self,
        _method: &str,
        metadata: &mut std::collections::BTreeMap<String, String>,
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
        metadata: &mut std::collections::BTreeMap<String, String>,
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
static CHAIN: GrpcInterceptorChain<'static> = GrpcInterceptorChain::new(&[&ADD_HOP, &REQUIRE_HOP]);

#[test]
fn gateway_validates_bin_metadata_and_applies_server_interceptors() {
    let mut gw = WireGateway::new(512, ProtocolVersion::CURRENT)
        .with_interceptor_chain(&CHAIN);
    gw.register_op(
        1,
        1,
        GatewayOperation {
            grpc_path: String::from("/orion.v1.Echo/Ping"),
            device_mtu: 256,
        },
    );
    let env = Envelope {
        version: Envelope::VERSION_1,
        class: FrameClass::Request,
        priority: Priority::Emergency,
        extra_flags: 0,
        status: WireStatus::Ok,
        correlation_id: 1,
        service_id: 1,
        method_id: 1,
        deadline_ms: 500,
        proto_version: ProtocolVersion::CURRENT,
        payload: b"ping",
    };
    let wire = make_wire_frame(&env);
    let headers = vec![(String::from("x-request-id"), String::from("r1"))];
    let mut observed = false;
    let clock = SyntheticClock::new(10);
    gw.process_uplink_with_clock(&wire, &clock, 0, &headers, None, |meta, _body| {
        observed = meta
            .headers
            .iter()
            .any(|(k, v)| k == "x-orion-hop" && v == "1");
        Ok(Vec::new())
    })
    .expect("intercepted");
    assert!(observed);

    let hostile = vec![(String::from("trace-bin"), "x".repeat(8_193))];
    observed = false;
    assert_eq!(
        gw.process_uplink_with_clock(&wire, &clock, 0, &hostile, None, |_meta, _body| {
            observed = false;
            Ok(Vec::new())
        }),
        Err(GrpcStatus::ResourceExhausted)
    );
    assert!(!observed);
}

#[test]
fn gateway_error_mapping_deadline_cancel_and_utf8_truncation() {
    let mut gw = WireGateway::new(512, ProtocolVersion::CURRENT);
    gw.register_op(
        1,
        1,
        GatewayOperation {
            grpc_path: String::from("/orion.v1.Echo/Ping"),
            device_mtu: 256,
        },
    );
    let req = Envelope {
        version: Envelope::VERSION_1,
        class: FrameClass::Request,
        priority: Priority::Emergency,
        extra_flags: 0,
        status: WireStatus::Ok,
        correlation_id: 99,
        service_id: 1,
        method_id: 1,
        deadline_ms: 500,
        proto_version: ProtocolVersion::CURRENT,
        payload: b"ping",
    };
    let wire_req = make_wire_frame(&req);
    let clock = SyntheticClock::new(1_100);
    let tok = CancellationToken::new();

    // Unregistered operation & CRC corruption mapping.
    let unreg = make_wire_frame(&Envelope {
        service_id: 99,
        method_id: 99,
        ..req
    });
    assert_eq!(
        gw.process_uplink_chunk(&unreg, 10, |_p, _b| Ok(vec![])),
        Err(GrpcStatus::InvalidArgument)
    );
    let mut bad_crc = wire_req.clone();
    bad_crc[3] ^= 0x01;
    assert_eq!(
        gw.process_uplink_chunk(&bad_crc, 10, |_p, _b| Ok(vec![])),
        Err(GrpcStatus::InvalidArgument)
    );

 // Expired relative deadline.
    assert_eq!(
        gw.process_uplink_chunk(&wire_req, 600, |_p, _b| Ok(vec![])),
        Err(GrpcStatus::DeadlineExceeded)
    );

 // Cancellation propagates to CancellationToken.
    let cancel = make_wire_frame(&Envelope {
        class: FrameClass::Cancel,
        ..req
    });
    assert_eq!(
        gw.process_uplink_with_clock(&cancel, &clock, 1_000, &[], Some(&tok), |_m, _b| Ok(vec![])),
        Err(GrpcStatus::Cancelled)
    );
    assert!(tok.is_cancelled());

 // Handler error encodes back to wire frame with mapped status.
    let err_wire = gw
        .process_uplink_chunk(&wire_req, 10, |_p, _b| Err(GrpcStatus::PermissionDenied))
        .expect("encoded err")
        .expect("frame");
    let mut err_dec = vec![0_u8; err_wire.len()];
    let err_len = cobs_decode(&err_wire[..err_wire.len() - 1], &mut err_dec).expect("cobs");
    let err_env = Envelope::decode_framed_crc32c(&err_dec[..err_len], ProtocolVersion::CURRENT)
        .expect("env");
    assert_eq!(err_env.status, WireStatus::PermissionDenied);
    assert_eq!(WireGateway::truncate_utf8_safe("héllo", 2), "h");
    assert_eq!(WireGateway::truncate_utf8_safe("héllo", 3), "hé");
}

#[test]
fn gateway_schema_translation_17_status_roundtrip_mux_and_credits() {
    static STR_NODE: SchemaNode = SchemaNode::Primitive(PrimitiveKind::Str);
    static BOOL_NODE: SchemaNode = SchemaNode::Primitive(PrimitiveKind::Bool);
    static FIELDS: [FieldDescriptor; 2] = [
        FieldDescriptor {
            name: "msg",
            alias: None,
            schema: &STR_NODE,
            presence: orion_contracts::Presence::Required,
            sensitivity: Sensitivity::Normal,
            constraints: &[],
            default_value: None,
            min_role: ProjectionRole::Public,
        },
        FieldDescriptor {
            name: "ok",
            alias: None,
            schema: &BOOL_NODE,
            presence: orion_contracts::Presence::Required,
            sensitivity: Sensitivity::Normal,
            constraints: &[],
            default_value: None,
            min_role: ProjectionRole::Public,
        },
    ];
    static SCHEMA: SchemaDescriptor = SchemaDescriptor {
        name: "PingDto",
        unknown_fields: UnknownFieldsPolicy::Reject,
        fields: &FIELDS,
    };

    let tlv = translate_json_to_tlv(br#"{"msg":"hi","ok":true}"#, &SCHEMA).expect("json->tlv");
    let json = translate_tlv_to_json(&tlv, &SCHEMA).expect("tlv->json");
    let s = core::str::from_utf8(&json).expect("utf8");
    assert!(s.contains("\"msg\":\"hi\"") && s.contains("\"ok\":true"));
    assert_eq!(
        translate_json_to_tlv(br#"{"extra":1}"#, &SCHEMA),
        Err(GrpcStatus::InvalidArgument)
    );

    for raw in 0..=16_u8 {
        let ws = WireStatus::from_u8(raw).expect("ws");
        let gs = WireGateway::map_wire_to_grpc(ws);
        assert_eq!(WireGateway::map_grpc_to_wire(gs), ws);
    }

    let mut mux = GatewayMux::new(2);
    mux.admit(1, Priority::Normal).expect("1");
    mux.admit(2, Priority::Normal).expect("2");
    assert_eq!(mux.admit(3, Priority::Normal), Err(GrpcStatus::ResourceExhausted));
    mux.admit(4, Priority::Emergency).expect("preempt");
    assert_eq!(mux.active_count(), 2);
    mux.complete(4);
    assert_eq!(mux.active_count(), 1);

    let mut credits = CreditFlowController::new(2, 4);
    credits.consume(2).expect("2");
    assert_eq!(credits.consume(1), Err(GrpcStatus::ResourceExhausted));
    credits.refill(10);
    assert_eq!(credits.available(), 4);
}

#[test]
fn gateway_schema_nested_objects_roundtrip() {
    use orion_contracts::Presence;
    static CITY_NODE: SchemaNode = SchemaNode::Primitive(PrimitiveKind::Str);
    static INNER_FIELDS: [FieldDescriptor; 1] = [FieldDescriptor {
        name: "city",
        alias: None,
        schema: &CITY_NODE,
        presence: Presence::Required,
        sensitivity: Sensitivity::Normal,
        constraints: &[],
        default_value: None,
        min_role: ProjectionRole::Public,
    }];
    static INNER: SchemaDescriptor = SchemaDescriptor {
        name: "Address",
        unknown_fields: UnknownFieldsPolicy::Reject,
        fields: &INNER_FIELDS,
    };
    static ADDR_NODE: SchemaNode = SchemaNode::Object(&INNER);
    static OUTER_FIELDS: [FieldDescriptor; 2] = [
        FieldDescriptor {
            name: "name",
            alias: None,
            schema: &CITY_NODE,
            presence: Presence::Required,
            sensitivity: Sensitivity::Normal,
            constraints: &[],
            default_value: None,
            min_role: ProjectionRole::Public,
        },
        FieldDescriptor {
            name: "address",
            alias: None,
            schema: &ADDR_NODE,
            presence: Presence::Required,
            sensitivity: Sensitivity::Normal,
            constraints: &[],
            default_value: None,
            min_role: ProjectionRole::Public,
        },
    ];
    static OUTER: SchemaDescriptor = SchemaDescriptor {
        name: "Person",
        unknown_fields: UnknownFieldsPolicy::Reject,
        fields: &OUTER_FIELDS,
    };
    let tlv = translate_json_to_tlv(br#"{"name":"ada","address":{"city":"lim"}}"#, &OUTER).expect("json->tlv");
    let json = translate_tlv_to_json(&tlv, &OUTER).expect("tlv->json");
    let s = core::str::from_utf8(&json).expect("utf8");
    assert!(s.contains("\"city\":\"lim\""), "nested city survived: {s}");
}


static REQUIRE_ONLY: GrpcInterceptorChain<'static> = GrpcInterceptorChain::new(&[&REQUIRE_HOP]);

fn ping_frame(correlation_id: u64) -> Vec<u8> {
    let env = Envelope {
        version: Envelope::VERSION_1,
        class: FrameClass::Request,
        priority: Priority::Normal,
        extra_flags: 0,
        status: WireStatus::Ok,
        correlation_id,
        service_id: 1,
        method_id: 1,
        deadline_ms: 0,
        proto_version: ProtocolVersion::CURRENT,
        payload: b"ping",
    };
    make_wire_frame(&env)
}

fn ping_gateway() -> WireGateway {
    let mut gw = WireGateway::new(512, ProtocolVersion::CURRENT);
    gw.register_op(
        1,
        1,
        GatewayOperation {
            grpc_path: String::from("/orion.v1.Echo/Ping"),
            device_mtu: 256,
        },
    );
    gw
}

#[test]
fn gateway_enforces_mux_and_credits_in_the_uplink_path() {
    let frame = ping_frame(1);

    let mut blocked = ping_gateway().with_mux(0);
    assert_eq!(
        blocked.process_uplink_chunk(&frame, 0, |_p, _b| Ok(vec![])),
        Err(GrpcStatus::ResourceExhausted)
    );
    assert_eq!(blocked.admissions(), 0);

    let mut admitted = ping_gateway().with_mux(1);
    assert!(admitted
        .process_uplink_chunk(&frame, 0, |_p, _b| Ok(vec![]))
        .is_ok());
    assert_eq!(admitted.admissions(), 1);
    assert_eq!(admitted.active_count(), 0);

    let mut no_credit = ping_gateway().with_credit_flow(0, 4);
    assert_eq!(
        no_credit.process_uplink_chunk(&frame, 0, |_p, _b| Ok(vec![])),
        Err(GrpcStatus::ResourceExhausted)
    );

    let mut counted = ping_gateway().with_credit_flow(1, 4);
    assert!(counted
        .process_uplink_chunk(&frame, 0, |_p, _b| Ok(vec![]))
        .is_ok());
    assert_eq!(counted.available_credits(), Some(1));

    let mut refilled = ping_gateway().with_credit_flow(1, 1);
    assert!(refilled
        .process_uplink_chunk(&frame, 0, |_p, _b| Ok(vec![]))
        .is_ok());
    assert!(refilled
        .process_uplink_chunk(&frame, 0, |_p, _b| Ok(vec![]))
        .is_ok());
    assert_eq!(refilled.available_credits(), Some(1));
}

#[test]
fn interceptor_rejection_releases_the_admission_slot() {
    let mut gw = ping_gateway()
        .with_mux(1)
        .with_interceptor_chain(&REQUIRE_ONLY);
    let frame = ping_frame(7);
    assert_eq!(
        gw.process_uplink_chunk(&frame, 0, |_p, _b| Ok(vec![])),
        Err(GrpcStatus::FailedPrecondition)
    );
    assert_eq!(gw.active_count(), 0);
}

#[test]
fn gateway_fuzz_corpus_replays_all_seeds() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let corpus = root.join("tests/corpus/gateway");
    let mut seeds: Vec<_> = std::fs::read_dir(&corpus)
        .expect("corpus dir")
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|path| path.extension().is_some_and(|ext| ext == "bin"))
        .collect();
    seeds.sort();
    assert_eq!(seeds.len(), 3, "expected frozen gateway fuzz corpus");
    for seed in seeds {
        let bytes = std::fs::read(seed).expect("seed bytes");
        orion_transport_grpc::fuzz_parse_gateway(&bytes);
    }
}
