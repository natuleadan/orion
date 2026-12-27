//! End-to-end checks of the stream/datagram dispatch surface exposed to callers.

use orion_contracts::DomainError;
use orion_mux::{DatagramProtocolAdapter, MatchPriority, ProtocolMux, SniffDecision, StreamProtocolAdapter, StreamResponse, UdpEchoAdapter}; use orion_server::{UnixBindingSupport, binding_support};

#[derive(Debug)]
struct PublicStream;

impl StreamProtocolAdapter for PublicStream {
    fn name(&self) -> &'static str {
        "public-stream"
    }
    fn sniff(&self, prefix: &[u8]) -> SniffDecision {
        if prefix.starts_with(b"PS") {
            SniffDecision::Matched
        } else {
            SniffDecision::NoMatch
        }
    }
    fn handle_stream(&self, prefix: &[u8]) -> Option<Result<StreamResponse, DomainError>> {
        Some(Ok(StreamResponse {
            adapter: self.name(),
            consumed: prefix.len(),
            payload: prefix.to_vec(),
        }))
    }
}

#[test]
fn public_stream_dispatch_reaches_real_handler() {
    let mut mux = ProtocolMux::new();
    mux.register_stream(Box::new(PublicStream));
    let response = mux
        .dispatch_stream(b"PS-frame")
        .expect("selected")
        .expect("handled");
    assert_eq!(response.adapter, "public-stream");
    assert_eq!(response.consumed, 8);
    assert_eq!(response.payload, b"PS-frame");
}

#[test]
fn public_datagram_dispatch_uses_production_adapter() {
    let mut mux = ProtocolMux::new();
    mux.register_datagram(Box::new(UdpEchoAdapter::default()));
    assert_eq!(
        UdpEchoAdapter::default().matches_datagram(b"ORION-UDP x"),
        MatchPriority::Dedicated
    );
    let response = mux
        .dispatch_datagram(b"ORION-UDP x")
        .expect("selected")
        .expect("handled");
    assert_eq!(response, b"ORION-ACK x");
}

#[test]
fn public_uds_capability_matches_target() {
    assert_eq!(binding_support() == UnixBindingSupport::Supported, cfg!(unix));
}
