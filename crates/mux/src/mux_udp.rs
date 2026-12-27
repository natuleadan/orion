//! MTU-bounded UDP datagram adapter for the `udp` feature profile.

use std::sync::Mutex;

use orion_contracts::DomainError;

use crate::mux::{DatagramProtocolAdapter, MatchPriority};
use crate::udp::UdpAntiAmplificationGuard;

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

/// Echo adapter that enforces the anti-amplification quota in the datagram path.
#[derive(Debug)]
pub struct UdpGuardedAdapter {
    inner: UdpEchoAdapter,
    guard: Mutex<UdpAntiAmplificationGuard>,
    peer: &'static str,
}

impl UdpGuardedAdapter {
    /// Creates a guarded adapter with a fresh quota for `peer`.
    #[must_use]
    pub fn new(max_datagram_size: usize, max_factor: u64, peer: &'static str) -> Self {
        let mut guard = UdpAntiAmplificationGuard::new(max_factor);
        guard.record_rx(
            peer,
            u64::try_from(max_datagram_size).unwrap_or(u64::MAX),
        );
        Self {
            inner: UdpEchoAdapter::new(max_datagram_size),
            guard: Mutex::new(guard),
            peer,
        }
    }

    /// Credits observed ingress to the anti-amplification budget.
    ///
    /// # Panics
    ///
    /// Panics if the quota mutex was poisoned by a previous caller.
    pub fn record_rx(&self, bytes: u64) {
        let mut guard = self.guard.lock().expect("udp guard poisoned");
        guard.record_rx(self.peer, bytes);
    }

    /// Creates a guarded adapter with a fixed pre-funded response budget.
    #[must_use]
    pub fn with_cap(inner: UdpEchoAdapter, cap_bytes: u64, peer: &'static str) -> Self {
        let mut guard = UdpAntiAmplificationGuard::new(1);
        guard.record_rx(peer, cap_bytes);
        Self {
            inner,
            guard: Mutex::new(guard),
            peer,
        }
    }

    /// Creates a guarded adapter sharing an already-accounted quota.
    #[must_use]
    pub const fn with_guard(
        inner: UdpEchoAdapter,
        guard: UdpAntiAmplificationGuard,
        peer: &'static str,
    ) -> Self {
        Self {
            inner,
            guard: Mutex::new(guard),
            peer,
        }
    }
}

impl DatagramProtocolAdapter for UdpGuardedAdapter {
    fn name(&self) -> &'static str {
        "udp-guarded-echo"
    }

    fn max_datagram_size(&self) -> usize {
        self.inner.max_datagram_size()
    }

    fn matches_datagram(&self, packet: &[u8]) -> MatchPriority {
        self.inner.matches_datagram(packet)
    }

    fn handle_datagram(&self, packet: &[u8]) -> Option<Result<Vec<u8>, DomainError>> {
        let response = self.inner.handle_datagram(packet)?;
        let bytes = response.ok()?;
        let mut guard = self.guard.lock().expect("udp guard poisoned");
        let sent = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        Some(guard.try_tx(self.peer, sent).map(|()| bytes))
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
