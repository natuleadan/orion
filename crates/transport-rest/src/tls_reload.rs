//! Hot-swappable TLS acceptor with validate-before-apply semantics.
//!
//! A candidate configuration is fully parsed into an acceptor before it
//! replaces the live one. Active connections keep their cloned handle, so a
//! reload never drops established streams.

use std::sync::Arc;
use std::sync::RwLock;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::error::RestError;
use crate::server::{ServerTlsConfig, build_tls_acceptor};

/// Atomically replaceable TLS acceptor.
pub struct ReloadableTlsAcceptor {
    current: Arc<RwLock<Arc<tokio_rustls::TlsAcceptor>>>,
    reloads: Arc<AtomicU64>,
}

impl std::fmt::Debug for ReloadableTlsAcceptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReloadableTlsAcceptor")
            .field("reloads", &self.reloads.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

impl Clone for ReloadableTlsAcceptor {
    fn clone(&self) -> Self {
        Self {
            current: Arc::clone(&self.current),
            reloads: Arc::clone(&self.reloads),
        }
    }
}

impl ReloadableTlsAcceptor {
    /// Builds the initial acceptor from `config`.
    ///
    /// # Errors
    ///
    /// Returns [`RestError::TlsConfigError`] when the initial PEM is invalid.
    pub fn new(config: &ServerTlsConfig) -> Result<Self, RestError> {
        let acceptor = build_tls_acceptor(config)?;
        Ok(Self {
            current: Arc::new(RwLock::new(Arc::new(acceptor))),
            reloads: Arc::new(AtomicU64::new(0)),
        })
    }

    /// Validates and publishes a replacement configuration.
    ///
    /// # Errors
    ///
    /// Returns [`RestError::TlsConfigError`] when the candidate is invalid;
    /// the live acceptor is left untouched in that case.
    pub fn reload(&self, config: &ServerTlsConfig) -> Result<(), RestError> {
        let candidate = build_tls_acceptor(config)?;
        let mut live = self.current.write().unwrap_or_else(std::sync::PoisonError::into_inner);
        *live = Arc::new(candidate);
        self.reloads.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    /// Returns a handle to the live acceptor.
    #[must_use]
    pub fn acceptor(&self) -> Arc<tokio_rustls::TlsAcceptor> {
        let guard = self
            .current
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(&guard)
    }

    /// Returns the number of successful reloads.
    pub fn reload_count(&self) -> u64 {
        self.reloads.load(Ordering::Acquire)
    }
}

/// Builds a `tokio_rustls::TlsConnector` trusting `ca_pem` and advertising `alpn_protocols`.
///
/// # Errors
///
/// Returns [`RestError::TlsConfigError`] if any CA certificate fails to parse.
#[cfg(feature = "tls")]
pub fn build_tls_connector(
    ca_pem: &[u8],
    alpn_protocols: &[&[u8]],
) -> Result<tokio_rustls::TlsConnector, RestError> {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;

    let mut roots = rustls::RootCertStore::empty();
    for ca in CertificateDer::pem_slice_iter(ca_pem) {
        let der = ca.map_err(|_e| RestError::TlsConfigError)?;
        roots.add(der).map_err(|_e| RestError::TlsConfigError)?;
    }
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|_e| RestError::TlsConfigError)?
    .with_root_certificates(roots)
    .with_no_client_auth();
    cfg.alpn_protocols = alpn_protocols.iter().map(|p| p.to_vec()).collect();
    Ok(tokio_rustls::TlsConnector::from(Arc::new(cfg)))
}

/// Connects to `addr` over TCP and completes a client TLS handshake advertising `alpn_protocols`.
///
/// # Errors
///
/// Returns [`RestError::TlsConfigError`] if certificate verification, TCP connect, or TLS handshake fails.
#[cfg(feature = "tls")]
pub async fn connect_tls(
    addr: std::net::SocketAddr,
    server_name: &str,
    ca_pem: &[u8],
    alpn_protocols: &[&[u8]],
) -> Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>, RestError> {
    use rustls::pki_types::ServerName;

    let connector = build_tls_connector(ca_pem, alpn_protocols)?;
    let name = ServerName::try_from(server_name.to_owned())
        .map_err(|_e| RestError::TlsConfigError)?;
    let stream = tokio::net::TcpStream::connect(addr)
        .await
        .map_err(|_e| RestError::TlsConfigError)?;
    connector
        .connect(name, stream)
        .await
        .map_err(|_e| RestError::TlsConfigError)
}

impl crate::server::ServerTlsConfig {
    /// Opts in to TLS early data (0-RTT) for this configuration.
    ///
    /// Early data is replayable by construction; enabling it is
    /// a deliberate consumer choice, never the default.
    #[must_use]
    pub const fn with_early_data(mut self) -> Self {
        self.enable_early_data = true;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::TlsMinVersion;

    fn config() -> ServerTlsConfig {
        let (cert, key) = crate::test_support::ephemeral_server_identity();
        ServerTlsConfig {
            cert_chain_pem: cert,
            private_key_pem: key,
            client_ca_pem: None,
            min_tls_version: TlsMinVersion::default(),
            enable_early_data: false,
        }
    }

    #[test]
    fn invalid_candidate_keeps_live_acceptor() {
        let live = ReloadableTlsAcceptor::new(&config()).expect("initial");
        let before = live.acceptor();
        let bad = ServerTlsConfig {
            cert_chain_pem: b"not a pem".to_vec(),
            private_key_pem: b"also invalid".to_vec(),
            client_ca_pem: None,
            min_tls_version: TlsMinVersion::default(),
            enable_early_data: false,
        };
        assert!(live.reload(&bad).is_err());
        assert_eq!(live.reload_count(), 0);
        assert!(Arc::ptr_eq(&live.acceptor(), &before));
    }

    #[test]
    fn valid_candidate_is_published() {
        let live = ReloadableTlsAcceptor::new(&config()).expect("initial");
        let before = live.acceptor();
        live.reload(&config()).expect("reloaded");
        assert_eq!(live.reload_count(), 1);
        assert!(!Arc::ptr_eq(&live.acceptor(), &before));
    }

    #[test]
    fn clones_share_the_live_acceptor() {
        let live = ReloadableTlsAcceptor::new(&config()).expect("initial");
        let other = live.clone();
        live.reload(&config()).expect("reloaded");
        assert_eq!(other.reload_count(), 1);
        assert!(Arc::ptr_eq(&other.acceptor(), &live.acceptor()));
    }

    #[test]
    fn early_data_is_off_unless_opted_in() {
        assert!(!config().enable_early_data, "default config keeps 0-RTT off");
        assert!(config().with_early_data().enable_early_data, "explicit opt-in enables it");
    }
    #[test]
    fn tls13_only_acceptor_rejects_tls12_client_handshake() {
        use rustls::pki_types::pem::PemObject;
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime");
        runtime.block_on(async {
        let base = config();
        let mut strict = base.clone();
        strict.min_tls_version = TlsMinVersion::Tls13;
        let live = ReloadableTlsAcceptor::new(&strict).expect("strict acceptor");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let _ = live.acceptor().accept(stream).await;
        });
        let mut roots = rustls::RootCertStore::empty();
        for cert in rustls::pki_types::CertificateDer::pem_slice_iter(&base.cert_chain_pem) {
            roots.add(cert.expect("cert der")).expect("root add");
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut client_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS12])
            .expect("tls12 client config")
            .with_root_certificates(roots)
            .with_no_client_auth();
        client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
        let stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let name = rustls::pki_types::ServerName::try_from(String::from("localhost")).expect("name");
        assert!(connector.connect(name, stream).await.is_err(), "TLS 1.2 handshake rejected");
        let _ = server.await;
        });
    }

}
