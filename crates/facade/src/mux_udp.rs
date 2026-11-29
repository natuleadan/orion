//! MTU-bounded UDP datagram adapter for the `udp` feature profile.

use orion_contracts::DomainError;

use crate::mux::{DatagramProtocolAdapter, MatchPriority};

const MAGIC: &[u8] = b"ORION-UDP";

/// Production datagram adapter echoing framed Orion probe packets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpEchoAdapter {
    max_datagram_size: usize,
}

impl Default for UdpEchoAdapter {
    fn default() -> Self {
        Self::new(1_200)
    }
}

impl UdpEchoAdapter {
    /// Creates an adapter with an explicit MTU-safe datagram cap.
    #[must_use]
    pub const fn new(max_datagram_size: usize) -> Self {
        Self { max_datagram_size }
    }
}

impl DatagramProtocolAdapter for UdpEchoAdapter {
    fn name(&self) -> &'static str {
        "udp-echo"
    }

    fn max_datagram_size(&self) -> usize {
        self.max_datagram_size
    }

    fn matches_datagram(&self, packet: &[u8]) -> MatchPriority {
        if packet.starts_with(MAGIC) {
            MatchPriority::Dedicated
        } else {
            MatchPriority::NoMatch
        }
    }

    fn handle_datagram(&self, packet: &[u8]) -> Option<Result<Vec<u8>, DomainError>> {
        if !packet.starts_with(MAGIC) || packet.len() > self.max_datagram_size {
            return None;
        }
        let mut response = Vec::with_capacity(packet.len());
        response.extend_from_slice(b"ORION-ACK");
        response.extend_from_slice(&packet[MAGIC.len()..]);
        Some(Ok(response))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_only_framed_packets() {
        let adapter = UdpEchoAdapter::default();
        assert_eq!(
            adapter.matches_datagram(b"ORION-UDP ping"),
            MatchPriority::Dedicated
        );
        assert_eq!(adapter.matches_datagram(b"other"), MatchPriority::NoMatch);
    }

    #[test]
    fn replies_with_ack_frame() {
        let adapter = UdpEchoAdapter::default();
        let response = adapter
            .handle_datagram(b"ORION-UDP ping")
            .expect("owned")
            .expect("ok");
        assert_eq!(response, b"ORION-ACK ping");
    }

    #[test]
    fn refuses_oversized_datagram() {
        let adapter = UdpEchoAdapter::new(8);
        assert!(adapter.handle_datagram(b"ORION-UDP ping").is_none());
    }

    #[test]
    fn mux_dispatches_through_production_adapter() {
        let mut mux = crate::mux::ProtocolMux::new();
        mux.register_datagram(Box::new(UdpEchoAdapter::default()));
        let response = mux
            .dispatch_datagram(b"ORION-UDP ping")
            .expect("selected")
            .expect("ok");
        assert_eq!(response, b"ORION-ACK ping");
    }
}
