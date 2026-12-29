//! Opt-in `quinn` + `h3` + `h3-quinn` QUIC transport configuration and wiring.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use orion_contracts::{DomainError, ErrorKind};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

use crate::{BindAddressUdp, MigrationPolicy};

/// Policy governing TLS 1.3 / QUIC `0-RTT` early-data acceptance on a QUIC endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum ZeroRttPolicy {
    /// Reject all `0-RTT` early data (safe default).
    #[default]
    Disabled,
    /// Accept `0-RTT` early data at TLS layer; HTTP/3 handlers must reject non-idempotent
    /// methods (`POST`, `PUT`, `PATCH`, `DELETE`) with `425 Too Early`.
    IdempotentOnly,
}

/// Marker descriptor for the active HTTP/3 QUIC stack (`quinn` + `h3` + `h3-quinn`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuicStackInfo {
    /// Supported ALPN protocol identifier.
    pub alpn: &'static [u8],
}

impl Default for QuicStackInfo {
    fn default() -> Self {
        Self { alpn: b"h3" }
    }
}

/// Configuration for a `quinn` QUIC HTTP/3 endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuicEndpointConfig {
    /// UDP bind target.
    pub bind: BindAddressUdp,
    /// ALPN identifier (`b"h3"`).
    pub alpn: &'static [u8],
    /// Maximum QUIC idle timeout in milliseconds.
    pub idle_timeout_ms: u64,
    /// Maximum concurrent bidirectional HTTP/3 streams per connection.
    pub max_concurrent_bidi_streams: u32,
    /// Peer address migration policy wired into `quinn::ServerConfig::migration`.
    pub migration_policy: MigrationPolicy,
    /// `0-RTT` early-data policy (`Disabled` by default).
    pub zero_rtt: ZeroRttPolicy,
}

impl Default for QuicEndpointConfig {
    fn default() -> Self {
        Self {
            bind: BindAddressUdp {
                addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
            },
            alpn: b"h3",
            idle_timeout_ms: 30_000,
            max_concurrent_bidi_streams: 128,
            migration_policy: MigrationPolicy::Allow,
            zero_rtt: ZeroRttPolicy::Disabled,
        }
    }
}

impl QuicEndpointConfig {
    /// Builds a [`quinn::TransportConfig`] enforcing idle timeout and stream concurrency caps.
    ///
    /// # Errors
    /// Returns [`DomainError`] if `idle_timeout_ms` exceeds `quinn::IdleTimeout` bounds.
    pub fn build_transport_config(&self) -> Result<quinn::TransportConfig, DomainError> {
        let mut cfg = quinn::TransportConfig::default();
        let timeout = quinn::IdleTimeout::try_from(Duration::from_millis(self.idle_timeout_ms))
            .map_err(|_e| {
                DomainError::new(
                    ErrorKind::InvalidInput,
                    "ORION_H3_IDLE_TIMEOUT",
                    "QUIC idle timeout exceeds protocol bounds",
                )
            })?;
        cfg.max_idle_timeout(Some(timeout));
        cfg.max_concurrent_bidi_streams(quinn::VarInt::from_u32(self.max_concurrent_bidi_streams));
        Ok(cfg)
    }

    /// Builds a [`quinn::ServerConfig`] backed by `rustls` (`ring` provider) and `self.alpn`.
    ///
    /// # Errors
    /// Returns [`DomainError`] if certificate/key PEM parsing or TLS config construction fails.
    pub fn build_server_config(
        &self,
        cert_pem: &[u8],
        key_pem: &[u8],
    ) -> Result<quinn::ServerConfig, DomainError> {
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_e| {
                DomainError::new(
                    ErrorKind::InvalidInput,
                    "ORION_H3_CERT_PEM",
                    "invalid QUIC server certificate PEM",
                )
            })?;
        if certs.is_empty() {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "ORION_H3_CERT_EMPTY",
                "missing QUIC server certificate PEM",
            ));
        }
        let key = PrivateKeyDer::from_pem_slice(key_pem).map_err(|_e| {
            DomainError::new(
                ErrorKind::InvalidInput,
                "ORION_H3_KEY_PEM",
                "invalid QUIC server private key PEM",
            )
        })?;
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_e| {
                DomainError::new(
                    ErrorKind::InvalidInput,
                    "ORION_H3_TLS13",
                    "failed to configure TLS 1.3 for QUIC",
                )
            })?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|_e| {
                DomainError::new(
                    ErrorKind::InvalidInput,
                    "ORION_H3_CERT_KEY",
                    "QUIC certificate and key mismatch",
                )
            })?;
        tls_cfg.max_early_data_size = match self.zero_rtt {
            ZeroRttPolicy::Disabled => 0,
            ZeroRttPolicy::IdempotentOnly => u32::MAX,
        };
        tls_cfg.alpn_protocols = vec![self.alpn.to_vec()];
        let quic_tls = quinn::crypto::rustls::QuicServerConfig::try_from(tls_cfg).map_err(|_e| {
            DomainError::new(
                ErrorKind::InvalidInput,
                "ORION_H3_QUIC_TLS",
                "failed to build QUIC server TLS config",
            )
        })?;
        let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_tls));
        server_cfg.migration(self.migration_policy == MigrationPolicy::Allow);
        server_cfg.transport_config(Arc::new(self.build_transport_config()?));
        Ok(server_cfg)
    }
}

/// Pending incoming QUIC connection before TLS/HTTP/3 upgrade.
pub type IncomingConnection = quinn::Incoming;

/// Live `quinn` UDP QUIC listener accepting HTTP/3 connections.
#[derive(Debug)]
pub struct QuicServer {
    endpoint: quinn::Endpoint,
    local_addr: SocketAddr,
}

impl QuicServer {
    /// Binds a live QUIC [`quinn::Endpoint::server`] on `config.bind.addr`.
    ///
    /// # Errors
    /// Returns [`DomainError`] if TLS configuration or UDP socket binding fails.
    pub fn bind(
        config: &QuicEndpointConfig,
        cert_pem: &[u8],
        key_pem: &[u8],
    ) -> Result<Self, DomainError> {
        let server_cfg = config.build_server_config(cert_pem, key_pem)?;
        let endpoint = quinn::Endpoint::server(server_cfg, config.bind.addr).map_err(|_e| {
            DomainError::new(
                ErrorKind::Unavailable,
                "ORION_H3_BIND",
                "failed to bind QUIC UDP endpoint",
            )
        })?;
        let local_addr = endpoint.local_addr().map_err(|_e| {
            DomainError::new(
                ErrorKind::Unavailable,
                "ORION_H3_LOCAL_ADDR",
                "failed to read bound QUIC UDP address",
            )
        })?;
        Ok(Self {
            endpoint,
            local_addr,
        })
    }

    /// Returns the bound UDP socket address.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Accepts the next incoming QUIC connection before completing the handshake.
    pub async fn accept_incoming(&self) -> Option<(SocketAddr, quinn::Incoming)> {
        let incoming = self.endpoint.accept().await?;
        let peer = incoming.remote_address();
        Some((peer, incoming))
    }

    /// Completes the QUIC handshake and HTTP/3 upgrade for an accepted `quinn::Incoming`.
    ///
    /// # Errors
    /// Returns [`DomainError`] if the QUIC handshake or HTTP/3 setup fails.
    pub async fn upgrade_incoming(
        incoming: quinn::Incoming,
    ) -> Result<h3::server::Connection<h3_quinn::Connection, Bytes>, DomainError> {
        let conn = incoming.await.map_err(|_e| {
            DomainError::new(
                ErrorKind::Unavailable,
                "ORION_H3_HANDSHAKE",
                "QUIC server handshake failed",
            )
        })?;
        h3::server::builder()
            .build(h3_quinn::Connection::new(conn))
            .await
            .map_err(|_e| {
                DomainError::new(
                    ErrorKind::Unavailable,
                    "ORION_H3_SERVER_INIT",
                    "HTTP/3 server connection setup failed",
                )
            })
    }

    /// Accepts the next incoming QUIC connection and upgrades it to an HTTP/3 server connection.
    ///
    /// # Errors
    /// Returns [`DomainError`] if the endpoint is closed, the QUIC handshake fails, or HTTP/3 setup fails.
    pub async fn accept_one_h3(
        &self,
    ) -> Result<h3::server::Connection<h3_quinn::Connection, Bytes>, DomainError> {
        let (_peer, incoming) = self.accept_incoming().await.ok_or_else(|| {
            DomainError::new(
                ErrorKind::Unavailable,
                "ORION_H3_CLOSED",
                "QUIC endpoint closed before accepting connection",
            )
        })?;
        Self::upgrade_incoming(incoming).await
    }

    /// Closes the underlying QUIC endpoint.
    pub fn close(&self) {
        self.endpoint.close(quinn::VarInt::from_u32(0), b"shutdown");
    }
}

/// Verifies that `quinn`, `h3`, and `h3-quinn` are linked when `feature = "http3"` is enabled.
#[must_use]
pub fn default_alpn() -> &'static [u8] {
    let _ = std::any::type_name::<quinn::Endpoint>();
    let _ = std::any::type_name::<h3_quinn::Endpoint>();
    let _ = std::any::type_name::<h3::error::Code>();
    QuicStackInfo::default().alpn
}
