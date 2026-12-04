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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::TlsMinVersion;

    fn ephemeral_server_identity() -> (Vec<u8>, Vec<u8>) {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("orion-tls-ephemeral-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("ephemeral tls dir");
        let config_path = dir.join("openssl.cnf");
        std::fs::write(
            &config_path,
            "[req]\ndistinguished_name = dn\nx509_extensions = v3_ext\nprompt = no\n[dn]\nCN = localhost\n[v3_ext]\nsubjectKeyIdentifier = hash\nauthorityKeyIdentifier = keyid:always\nbasicConstraints = CA:true\nkeyUsage = digitalSignature, keyEncipherment\nsubjectAltName = DNS:localhost, IP:127.0.0.1\n",
        )
        .expect("openssl config");
        let key_path = dir.join("key.pem");
        let cert_path = dir.join("cert.pem");
        let output = std::process::Command::new("openssl")
            .args([
                "req", "-x509", "-newkey", "rsa:2048",
                "-keyout", key_path.to_str().expect("key path utf8"),
                "-out", cert_path.to_str().expect("cert path utf8"),
                "-days", "1", "-nodes", "-config", config_path.to_str().expect("config path utf8"),
            ])
            .output()
            .expect("openssl must be available for ephemeral test identity");
        assert!(
            output.status.success(),
            "openssl identity generation failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let cert = std::fs::read(&cert_path).expect("ephemeral cert");
        let key = std::fs::read(&key_path).expect("ephemeral key");
        let _ = std::fs::remove_dir_all(&dir);
        (cert, key)
    }

    fn config() -> ServerTlsConfig {
        let (cert, key) = ephemeral_server_identity();
        ServerTlsConfig {
            cert_chain_pem: cert,
            private_key_pem: key,
            client_ca_pem: None,
            min_tls_version: TlsMinVersion::default(),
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
}
