//! Outbound clients: trace propagation, certificate pinning, and datagram safety.

use std::collections::BTreeMap;
use orion_contracts::OperationCall;
use orion_facade::{ClientTlsConfig, OutboundHttpClient, ProtocolMux, DatagramProtocolAdapter, MatchPriority, PinConfig, UdpAntiAmplificationGuard};
use orion_security::SsrfPolicy;
use orion_facade::client::OutboundBreakerState;

#[derive(Debug)] struct Dat;

impl DatagramProtocolAdapter for Dat {
 fn name(&self) -> &'static str { "dat" }
 fn max_datagram_size(&self) -> usize { 4 }
 fn matches_datagram(&self, p: &[u8]) -> MatchPriority { if p.starts_with(b"D") { MatchPriority::Dedicated } else { MatchPriority::NoMatch } }
}

#[test] fn child_traceparent_and_outbound_request_id_are_propagated() {
    let parent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"; let child = OutboundHttpClient::child_traceparent(parent, "req-1").expect("valid child");
    assert!(child.starts_with("00-4bf92f3577b34da6a3ce929d0e0e4736-"), "trace id preserved"); assert_ne!(child, parent, "new span id generated");
    assert!(OutboundHttpClient::child_traceparent(parent, "bad\nheader").is_err(), "header injection rejected");
    let call = OperationCall { operation: String::from("https://example.com"), payload: Vec::new(), metadata: BTreeMap::from([(String::from("traceparent"), String::from(parent)), (String::from("x-request-id"), String::from("req-1"))]) };
    let client = OutboundHttpClient::new(SsrfPolicy::default(), ClientTlsConfig { ca_pem: None, spki_pins: None }); let headers = client.outbound_headers(&call).expect("outbound headers");
    assert_eq!(headers.get("x-request-id").map(String::as_str), Some("req-1"), "request id forwarded"); assert_eq!(headers.get("traceparent").map(String::as_str), Some(child.as_str()), "child trace forwarded");
    client.open_breaker();
    assert_eq!(client.breaker_state(), OutboundBreakerState::Open, "breaker opens without transport"); }

#[test] fn pin_config_and_spki_verification() {
 let pin = PinConfig { allowed_pins: vec![String::from("sha256//pin")] }; assert_eq!(pin.allowed_pins.len(), 1, "pin configured");
 let digest = orion_crypto::spki_fingerprint(b"cert-der"); assert!(digest.starts_with("sha256/"), "spki digest canonical form");
 let client = orion_facade::OutboundHttpClient::new(SsrfPolicy::default(), orion_facade::ClientTlsConfig { ca_pem: None, spki_pins: Some(PinConfig { allowed_pins: vec![String::from("sha256//pin")] }) });
 assert!(client.verify_spki("sha256//pin").is_ok(), "matching pin accepted"); assert!(client.verify_spki("sha256//other").is_err(), "foreign pin rejected");
}

#[test] fn datagram_adapter_and_anti_amplification() {
 let mut mux = ProtocolMux::new(); mux.register_datagram(Box::new(Dat)); assert_eq!(mux.route_datagram(b"D12"), Some("dat"), "datagram adapter routed");
 assert_eq!(mux.route_datagram(b"D12345"), None, "mtu ceiling enforced"); let mut guard = UdpAntiAmplificationGuard::new(2); guard.record_rx("1.2.3.4", 4); assert!(guard.try_tx("1.2.3.4", 8).is_ok(), "response within budget");
 assert_eq!(guard.try_tx("1.2.3.4", 1).expect_err("amplify").code(), "UDP_ANTI_AMPLIFICATION", "amplification refused");
}

#[test] fn configured_parent_traceparent_and_tracestate_are_forwarded() {
    let parent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let client = OutboundHttpClient::new(SsrfPolicy::default(), ClientTlsConfig { ca_pem: None, spki_pins: None })
        .with_parent_traceparent(Some(String::from(parent)), Some(String::from("vendor=v1")));
    let call = OperationCall { operation: String::from("https://example.com"), payload: Vec::new(), metadata: BTreeMap::from([(String::from("x-request-id"), String::from("req-9"))]) };
    let headers = client.outbound_headers(&call).expect("outbound headers");
    let forwarded = headers.get("traceparent").expect("child traceparent forwarded");
    assert!(forwarded.starts_with("00-4bf92f3577b34da6a3ce929d0e0e4736-"), "configured parent continues trace: {forwarded}");
    assert_ne!(forwarded, parent, "child span id differs from parent");
    assert_eq!(headers.get("tracestate").map(String::as_str), Some("vendor=v1"), "valid tracestate forwarded");

    let bare = OutboundHttpClient::new(SsrfPolicy::default(), ClientTlsConfig { ca_pem: None, spki_pins: None });
    let bare_headers = bare.outbound_headers(&call).expect("bare outbound headers");
    assert!(!bare_headers.contains_key("traceparent"), "no configured parent, no traceparent header");
}
