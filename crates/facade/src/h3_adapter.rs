//! Opt-in HTTP/3 QUIC protocol adapter for `ProtocolMux` (`feature = "http3"`).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Mutex;

use orion_contracts::{BoxFuture, DomainError};
use orion_transport_h3::{
    AltSvcConfig, EarlyDataDecision, HandshakePhase, QpackGuard, QuicConnectionState,
    evaluate_zero_rtt,
};

use crate::mux::{HttpProtocolAdapter, MatchPriority};

/// `ProtocolMux` adapter bridging `orion-transport-h3` (`Alt-Svc`, `0-RTT`, QPACK `431`, `GOAWAY`).
#[derive(Debug)]
pub struct H3ProtocolAdapter {
    alt_svc: AltSvcConfig,
    qpack: QpackGuard,
    conn: Mutex<QuicConnectionState>,
}

impl Default for H3ProtocolAdapter {
    fn default() -> Self {
        Self::new(443)
    }
}

impl H3ProtocolAdapter {
    /// Creates an [`H3ProtocolAdapter`] advertising `port` via `Alt-Svc`.
    #[must_use]
    pub fn new(port: u16) -> Self {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        Self {
            alt_svc: AltSvcConfig {
                port,
                max_age_secs: 86_400,
            },
            qpack: QpackGuard::default(),
            conn: Mutex::new(QuicConnectionState::new(addr)),
        }
    }

    /// Returns the formatted `Alt-Svc` header value.
    #[must_use]
    pub fn alt_svc_header(&self) -> String {
        self.alt_svc.header_value()
    }

    /// Evaluates `0-RTT` eligibility for `(method, phase)`.
    #[must_use]
    pub fn check_zero_rtt(&self, method: &str, phase: HandshakePhase) -> EarlyDataDecision {
        evaluate_zero_rtt(method, phase)
    }

    /// Validates QPACK header section size (`431` on overflow).
    ///
    /// # Errors
    /// Returns [`DomainError`] (`InvalidInput`) when `total_bytes` exceeds the QPACK cap.
    pub fn check_qpack_size(&self, total_bytes: usize) -> Result<(), DomainError> {
        self.qpack.check_size(total_bytes)
    }

    /// Initiates `GOAWAY` drain and emits the encoded HTTP/3 `GOAWAY` frame.
    ///
    /// # Errors
    /// Returns [`DomainError`] on lock poisoning or drain timeout.
    pub fn drain_goaway(
        &self,
        last_stream_id: u64,
        timeout_ms: u64,
        elapsed_ms: u64,
    ) -> Result<Vec<u8>, DomainError> {
        let mut guard = self.conn.lock().map_err(|_p| {
            DomainError::new(
                orion_contracts::ErrorKind::Internal,
                "ORION_H3_ADAPTER_LOCK",
                "h3 adapter lock poisoned",
            )
        })?;
        guard.drain(last_stream_id, timeout_ms, elapsed_ms)
    }
}

impl HttpProtocolAdapter for H3ProtocolAdapter {
    fn name(&self) -> &'static str {
        "http3"
    }

    fn matches_http(&self, _method: &str, path: &str, upgrade: Option<&str>) -> MatchPriority {
        if upgrade.is_some_and(|u| u.eq_ignore_ascii_case("h3")) || path.starts_with("/h3/") {
            MatchPriority::Dedicated
        } else {
            MatchPriority::NoMatch
        }
    }

    fn drain(&self, timeout_ms: u64) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let _ = self.drain_goaway(0, timeout_ms, 0);
        })
    }
}
