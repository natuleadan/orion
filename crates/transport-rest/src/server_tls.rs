//! Sovereign SNI multi-certificate and configurable ALPN TLS server builder
//! (`feature = "tls"`, never exposes `rustls` types in its public API).

use std::sync::Arc;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert, ResolvesServerCertUsingSni};
use rustls::sign::CertifiedKey;

use crate::error::RestError;
use crate::server::{ServerTlsConfig, TlsMinVersion};

/// Per-hostname TLS certificate/key pair for SNI multi-certificate selection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SniCertConfig {
    /// DNS hostname matched against the TLS `ClientHello` SNI extension.
    pub hostname: String,
    /// PEM-encoded certificate chain for `hostname`.
    pub cert_chain_pem: Vec<u8>,
    /// PEM-encoded private key for `hostname`.
    pub private_key_pem: Vec<u8>,
}

/// Extended sovereign TLS server options adding opt-in SNI certificates and
/// configurable ALPN protocol negotiation over [`ServerTlsConfig`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerTlsOptions {
    /// Base certificate, mTLS CA, minimum TLS version, and early-data settings.
    pub base: ServerTlsConfig,
    /// Additional per-hostname certificates resolved via TLS SNI.
    pub sni_certs: Vec<SniCertConfig>,
    /// Ordered ALPN protocol identifiers (defaults to `["h2", "http/1.1"]` when empty).
    pub alpn_protocols: Vec<Vec<u8>>,
}

impl ServerTlsOptions {
    /// Wraps a base [`ServerTlsConfig`] with default ALPN (`h2`, `http/1.1`) and no SNI overrides.
    #[must_use]
    pub const fn new(base: ServerTlsConfig) -> Self {
        Self {
            base,
            sni_certs: Vec::new(),
            alpn_protocols: Vec::new(),
        }
    }

    /// Registers an additional SNI certificate/key pair for `hostname`.
    #[must_use]
    pub fn with_sni_cert(mut self, cert: SniCertConfig) -> Self {
        self.sni_certs.push(cert);
        self
    }

    /// Configures the ordered ALPN protocol list (e.g., `[b"http/1.1".to_vec()]`).
    #[must_use]
    pub fn with_alpn_protocols(mut self, protocols: Vec<Vec<u8>>) -> Self {
        self.alpn_protocols = protocols;
        self
    }
}

#[derive(Debug)]
struct SniOrDefaultResolver {
    sni: ResolvesServerCertUsingSni,
    default: Arc<CertifiedKey>,
}

impl ResolvesServerCert for SniOrDefaultResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.sni
            .resolve(client_hello)
            .or_else(|| Some(Arc::clone(&self.default)))
    }
}

fn parse_certified_key(
    cert_pem: &[u8],
    key_pem: &[u8],
    provider: &rustls::crypto::CryptoProvider,
) -> Result<Arc<CertifiedKey>, RestError> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_e| RestError::TlsConfigError)?;
    let key = PrivateKeyDer::from_pem_slice(key_pem).map_err(|_e| RestError::TlsConfigError)?;
    let signing_key = provider
        .key_provider
        .load_private_key(key)
        .map_err(|_e| RestError::TlsConfigError)?;
    let ck = CertifiedKey::new(certs, signing_key);
    ck.keys_match().map_err(|_e| RestError::TlsConfigError)?;
    Ok(Arc::new(ck))
}

/// Builds a `tokio_rustls::TlsAcceptor` from [`ServerTlsOptions`], supporting
/// SNI multi-certificate selection, custom ALPN protocols, mTLS, and TLS version pinning.
///
/// # Errors
///
/// Returns [`RestError::TlsConfigError`] if any certificate, key, SNI hostname,
/// or client CA fails validation.
pub fn build_tls_acceptor_with_options(
    opts: &ServerTlsOptions,
) -> Result<tokio_rustls::TlsAcceptor, RestError> {
    let cfg = &opts.base;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let versions = tls_protocol_versions(cfg.min_tls_version);
    let wants_verifier = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(versions)
        .map_err(|_err| RestError::TlsConfigError)?;

    let wants_cert = if let Some(ref ca_pem) = cfg.client_ca_pem {
        let mut roots = rustls::RootCertStore::empty();
        for ca in CertificateDer::pem_slice_iter(ca_pem) {
            let der = ca.map_err(|_e| RestError::TlsConfigError)?;
            roots.add(der).map_err(|_e| RestError::TlsConfigError)?;
        }
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::clone(&provider),
        )
        .build()
        .map_err(|_e| RestError::TlsConfigError)?;
        wants_verifier.with_client_cert_verifier(verifier)
    } else {
        wants_verifier.with_no_client_auth()
    };

    let mut server_cfg = if opts.sni_certs.is_empty() {
        let certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(&cfg.cert_chain_pem)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_e| RestError::TlsConfigError)?;
        let key = PrivateKeyDer::from_pem_slice(&cfg.private_key_pem)
            .map_err(|_e| RestError::TlsConfigError)?;
        wants_cert
            .with_single_cert(certs, key)
            .map_err(|_e| RestError::TlsConfigError)?
    } else {
        let default = parse_certified_key(&cfg.cert_chain_pem, &cfg.private_key_pem, &provider)?;
        let mut sni = ResolvesServerCertUsingSni::new();
        for entry in &opts.sni_certs {
            let ck = parse_certified_key(&entry.cert_chain_pem, &entry.private_key_pem, &provider)?;
            sni.add(&entry.hostname, (*ck).clone())
                .map_err(|_e| RestError::TlsConfigError)?;
        }
        wants_cert.with_cert_resolver(Arc::new(SniOrDefaultResolver { sni, default }))
    };

    server_cfg.max_early_data_size = if cfg.enable_early_data { 64 * 1024 } else { 0 };
    server_cfg.alpn_protocols = if opts.alpn_protocols.is_empty() {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        opts.alpn_protocols.clone()
    };
    Ok(tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg)))
}

pub(crate) fn tls_protocol_versions(min: TlsMinVersion) -> &'static [&'static rustls::SupportedProtocolVersion] {
    static TLS12_UP: [&rustls::SupportedProtocolVersion; 2] =
        [&rustls::version::TLS12, &rustls::version::TLS13];
    static TLS13_ONLY: [&rustls::SupportedProtocolVersion; 1] = [&rustls::version::TLS13];
    match min {
        TlsMinVersion::Tls12 => &TLS12_UP,
        TlsMinVersion::Tls13 => &TLS13_ONLY,
    }
}
