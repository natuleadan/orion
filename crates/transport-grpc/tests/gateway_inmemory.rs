//! In-memory `wire` ↔ `gRPC` gateway verification.

use orion_contracts::{Priority, ProtocolVersion};
use orion_transport_grpc::{GatewayOperation, GrpcStatus, WireGateway};
use orion_wire::{Envelope, FrameClass, WireStatus, cobs_decode, cobs_encode, crc32c};

fn make_wire_frame(env: &Envelope<'_>) -> Vec<u8> {
    let mut raw = vec![0_u8; 34 + env.payload.len()];
    let n = env.encode(&mut raw).expect("encode env");
    let crc = crc32c(&raw[..n]);
    raw[n..n + 4].copy_from_slice(&crc.to_le_bytes());
    let mut out = vec![0_u8; n + 16];
    let c_len = cobs_encode(&raw[..n + 4], &mut out).expect("cobs");
    out[c_len] = 0x00;
    out.truncate(c_len + 1);
    out
}

#[test]
fn gateway_matrix_drip_noise_mtu_cancel_and_utf8_truncation() {
    let mut gw = WireGateway::new(512, ProtocolVersion::CURRENT);
    gw.register_op(
        1,
        1,
        GatewayOperation {
            grpc_path: String::from("/orion.v1.Echo/Ping"),
            device_mtu: 64,
        },
    );

    let req = Envelope {
        version: Envelope::VERSION_1,
        class: FrameClass::Request,
        priority: Priority::Normal,
        status: WireStatus::Ok,
        correlation_id: 99,
        service_id: 1,
        method_id: 1,
        deadline_ms: 500,
        proto_version: ProtocolVersion::CURRENT,
        payload: b"ping",
    };
    let wire_req = make_wire_frame(&req);

 // COBS zero noise + 1-byte drip
    gw.process_uplink_chunk(&[0x00, 0x00], 10, |_p, _b| Ok(vec![]))
        .expect("noise");
    let mut resp_wire = None;
    for &b in &wire_req {
        if let Some(r) = gw
            .process_uplink_chunk(&[b], 10, |path, body| {
                assert_eq!(path, "/orion.v1.Echo/Ping");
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
    let env_resp = Envelope::decode(&dec[..raw_len - 4], ProtocolVersion::CURRENT).expect("resp");
    assert_eq!(env_resp.payload, b"pong");

 // downlink exceeds device MTU (64 bytes)
    assert_eq!(
        gw.process_uplink_chunk(&wire_req, 10, |_p, _b| Ok(vec![0x55; 128])),
        Err(GrpcStatus::ResourceExhausted)
    );

 // unregistered operation
    let unreg = make_wire_frame(&Envelope {
        service_id: 99,
        method_id: 99,
        ..req
    });
    assert_eq!(
        gw.process_uplink_chunk(&unreg, 10, |_p, _b| Ok(vec![])),
        Err(GrpcStatus::InvalidArgument)
    );

 // expired relative deadline
    assert_eq!(
        gw.process_uplink_chunk(&wire_req, 600, |_p, _b| Ok(vec![])),
        Err(GrpcStatus::DeadlineExceeded)
    );

 // cross cancellation
    let cancel = make_wire_frame(&Envelope {
        class: FrameClass::Cancel,
        ..req
    });
    assert_eq!(
        gw.process_uplink_chunk(&cancel, 10, |_p, _b| Ok(vec![])),
        Err(GrpcStatus::Cancelled)
    );

 // 17-status map, header whitelist, UTF-8 safe truncation
    assert_eq!(WireGateway::map_wire_to_grpc(WireStatus::Ok), GrpcStatus::Ok);
    assert_eq!(
        WireGateway::map_wire_to_grpc(WireStatus::ResourceExhausted),
        GrpcStatus::ResourceExhausted
    );
    let filtered = gw.filter_metadata(&[
        (String::from("x-request-id"), String::from("r1")),
        (String::from("x-internal-secret"), String::from("leak")),
    ]);
    assert_eq!(filtered.len(), 1);
    assert_eq!(WireGateway::truncate_utf8_safe("holá", 4), "hol");
}
