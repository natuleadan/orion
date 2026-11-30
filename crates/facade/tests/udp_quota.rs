//! Observable UDP datagram flow with anti-amplification quota.

use orion_contracts::ErrorKind;
use orion_facade::{
    DatagramProtocolAdapter, ProtocolMux, UdpAntiAmplificationGuard, UdpEchoAdapter,
    UdpGuardedAdapter,
};

#[test]
fn udp_datagram_flow_enforces_anti_amplification() {
    let adapter = UdpEchoAdapter::new(64);
    let packet = b"ORION-UDP-payload";
    let response = adapter
        .handle_datagram(packet)
        .expect("matched datagram")
        .expect("no domain error");
    assert_eq!(response, b"ORION-ACK-payload");

    let mut guard = UdpAntiAmplificationGuard::new(2);
    guard.record_rx("203.0.113.5", 16);
    assert!(guard.try_tx("203.0.113.5", 32).is_ok());
    let rejected = guard.try_tx("203.0.113.5", 1).expect_err("quota");
    assert_eq!(rejected.kind(), ErrorKind::RateLimited);
}

#[test]
fn datagram_adapter_path_rejects_response_over_quota() {
    let adapter = UdpGuardedAdapter::with_cap(UdpEchoAdapter::new(64), 32, "203.0.113.5");
    let packet = b"ORION-UDP-payload";
    adapter
        .handle_datagram(packet)
        .expect("matched datagram")
        .expect("first response within quota");
    let rejected = adapter
        .handle_datagram(packet)
        .expect("matched datagram")
        .expect_err("exhausted quota");
    assert_eq!(rejected.kind(), ErrorKind::RateLimited);

    let mut mux = ProtocolMux::new();
    mux.register_datagram(Box::new(adapter));
    assert_eq!(mux.route_datagram(packet), Some("udp-guarded-echo"));
    let through_mux = mux
        .dispatch_datagram(packet)
        .expect("mux selected datagram")
        .expect_err("exhausted quota through mux");
    assert_eq!(through_mux.kind(), ErrorKind::RateLimited);
}

#[test]
fn datagram_adapter_credits_observed_ingress() {
    let adapter = UdpGuardedAdapter::with_cap(UdpEchoAdapter::new(64), 0, "203.0.113.7");
    adapter.record_rx(4);
    let rejected = adapter
        .handle_datagram(b"ORION-UDP-payload")
        .expect("matched datagram")
        .expect_err("observed ingress too small");
    assert_eq!(rejected.kind(), ErrorKind::RateLimited);
}
