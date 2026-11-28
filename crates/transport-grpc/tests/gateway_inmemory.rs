//! In-memory wire <-> gRPC gateway verification: schema translation, 17x17 status mapping,
//! multiplexing backpressure, credit flow control, deadline propagation, and MTU bounds.

use orion_contracts::test_util::SyntheticClock;
use orion_contracts::{
    CancellationToken, FieldDescriptor, PrimitiveKind, Priority, ProjectionRole, ProtocolVersion,
    SchemaDescriptor, SchemaNode, Sensitivity, UnknownFieldsPolicy,
};
use orion_transport_grpc::{
    CreditFlowController, GatewayMux, GatewayOperation, GrpcStatus, WireGateway,
    translate_json_to_tlv, translate_tlv_to_json,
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
    assert_eq!(WireGateway::truncate_utf8_safe("holá", 4), "hol");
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
