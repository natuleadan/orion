//! Per-IP UDP anti-amplification quota for datagram adapters.

use std::collections::BTreeMap;

use orion_contracts::{DomainError, ErrorKind};

/// Per-IP quota enforcing `tx <= rx * factor` before address validation.
#[derive(Debug, Default)]
pub struct UdpAntiAmplificationGuard {
    rx_bytes: BTreeMap<String, u64>,
    tx_bytes: BTreeMap<String, u64>,
    max_factor: u64,
}

impl UdpAntiAmplificationGuard {
    /// Creates a guard with the given amplification factor.
    pub fn new(max_factor: u64) -> Self {
        Self {
            rx_bytes: BTreeMap::new(),
            tx_bytes: BTreeMap::new(),
            max_factor: max_factor.max(1),
        }
    }

    /// Records `bytes` received from `peer_ip`.
    pub fn record_rx(&mut self, peer_ip: &str, bytes: u64) {
        let entry = self.rx_bytes.entry(String::from(peer_ip)).or_insert(0);
        *entry = entry.saturating_add(bytes);
    }

    /// Checks and records `bytes` sent to `peer_ip`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`RateLimited`) when the budget is exceeded.
    pub fn try_tx(&mut self, peer_ip: &str, bytes: u64) -> Result<(), DomainError> {
        let rx = *self.rx_bytes.get(peer_ip).unwrap_or(&0);
        let tx = *self.tx_bytes.get(peer_ip).unwrap_or(&0);
        let cap = rx.saturating_mul(self.max_factor);
        if tx.saturating_add(bytes) > cap {
            return Err(DomainError::new(
                ErrorKind::RateLimited,
                "UDP_ANTI_AMPLIFICATION",
                "udp response exceeds anti-amplification budget",
            ));
        }
        self.tx_bytes.insert(String::from(peer_ip), tx + bytes);
        Ok(())
    }
}
