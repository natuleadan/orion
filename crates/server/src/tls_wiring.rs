//! PEM reload source and TLS bridge used by the signal-driven reload loop.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use orion_contracts::{CancellationToken, DomainError, ErrorKind};
use orion_transport_rest::{ReloadableTlsAcceptor, ServerTlsConfig, TlsMinVersion, build_tls_acceptor};

use crate::reload::{ReloadSignal, ReloadSource, SignalReceiver};

/// Loads a TLS configuration from PEM files, validating it before publishing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PemReloadSource {
    cert: PathBuf,
    key: PathBuf,
    ca: Option<PathBuf>,
}

impl PemReloadSource {
    /// Creates a source for a certificate/key pair.
    pub fn new(
        cert_path: impl AsRef<Path>,
        key_path: impl AsRef<Path>,
    ) -> Self {
        Self {
            cert: cert_path.as_ref().to_owned(),
            key: key_path.as_ref().to_owned(),
            ca: None,
        }
    }

    /// Adds an optional client CA bundle for mTLS.
    #[must_use]
    pub fn with_ca(mut self, ca_path: impl AsRef<Path>) -> Self {
        self.ca = Some(ca_path.as_ref().to_owned());
        self
    }
}

impl ReloadSource<ServerTlsConfig> for PemReloadSource {
    fn load(&mut self) -> Result<ServerTlsConfig, DomainError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&self.key)
                .map_err(|_err| tls_failure("TLS_KEY_READ"))?
                .permissions()
                .mode();
            if mode & 0o077 != 0 {
                return Err(tls_failure("TLS_KEY_PERMISSIONS"));
            }
        }
        let config = ServerTlsConfig {
            cert_chain_pem: std::fs::read(&self.cert).map_err(|_err| tls_failure("TLS_CERT_READ"))?,
            private_key_pem: std::fs::read(&self.key).map_err(|_err| tls_failure("TLS_KEY_READ"))?,
            client_ca_pem: self
                .ca
                .as_ref()
                .map(std::fs::read)
                .transpose()
                .map_err(|_err| tls_failure("TLS_CA_READ"))?,
            min_tls_version: TlsMinVersion::default(), enable_early_data: false,
        };
        build_tls_acceptor(&config).map_err(|_err| tls_failure("TLS_PEM_VALIDATION"))?;
        Ok(config)
    }
}

/// Applies validated configurations to a live TLS acceptor exactly once.
#[derive(Debug)]
pub struct TlsReloadBridge {
    target: ReloadableTlsAcceptor,
    template: ServerTlsConfig,
    applied: Mutex<Option<ServerTlsConfig>>,
}

impl TlsReloadBridge {
    /// Builds a bridge from an initial validated configuration.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when the initial PEM material is invalid.
    pub fn new(initial: &ServerTlsConfig) -> Result<Self, DomainError> {
        let target = ReloadableTlsAcceptor::new(initial)
            .map_err(|_err| tls_failure("TLS_INITIAL_PEM"))?;
        Ok(Self {
            target,
            template: initial.clone(),
            applied: Mutex::new(Some(initial.clone())),
        })
    }

    /// Returns a handle to the live acceptor served by the HTTPS listener.
    #[must_use]
    pub fn acceptor(&self) -> ReloadableTlsAcceptor {
        self.target.clone()
    }

    /// Returns the last configuration applied to the live acceptor.
    #[must_use]
    pub fn applied_config(&self) -> Option<ServerTlsConfig> {
        self.applied.lock().ok().and_then(|guard| guard.clone())
    }

    /// Publishes `candidate` when it differs from the last applied config.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when the candidate is invalid or the state is poisoned.
    pub fn sync(&self, candidate: &ServerTlsConfig) -> Result<bool, DomainError> {
        let mut applied = self.applied.lock().map_err(|_err| tls_internal("TLS_BRIDGE_LOCK"))?;
        let mut effective = candidate.clone();
        effective.min_tls_version = self.template.min_tls_version;
        effective.enable_early_data = self.template.enable_early_data;
        if effective.client_ca_pem.is_none() && self.template.client_ca_pem.is_some() {
            effective.client_ca_pem.clone_from(&self.template.client_ca_pem);
        }
        if applied.as_ref() == Some(&effective) {
            return Ok(false);
        }
        self.target.reload(&effective).map_err(|_err| tls_failure("TLS_RELOAD"))?;
        *applied = Some(effective);
        Ok(true)
    }

    /// Returns the number of successful publications.
    pub fn reload_count(&self) -> u64 {
        self.target.reload_count()
    }
}

/// Drives PEM reload signals into a live TLS bridge until cancellation.
///
/// Invalid PEM material or unreadable key permissions are ignored for that
/// signal so the loop remains alive for subsequent reloads.
///
/// # Errors
///
/// The signature retains [`DomainError`] for API stability; source and
/// reload failures are currently absorbed rather than terminating the loop.
pub async fn run_tls_reload_loop<S>(
    mut source: S,
    bridge: &TlsReloadBridge,
    cancellation: CancellationToken,
) -> Result<(), DomainError>
where
    S: ReloadSource<ServerTlsConfig>,
{
    let mut signals = SignalReceiver::new();
    loop {
        tokio::select! {
            signal = signals.recv() => {
                match signal {
                    ReloadSignal::Hangup => {
                        // Invalid PEM material or permissions must not terminate
                        // the reload loop; keep listening for the next signal.
                        if let Ok(candidate) = source.load() {
                            let _ = bridge.sync(&candidate);
                        }
                    }
                    _ => return Ok(()),
                }
            }
            () = wait_cancelled(&cancellation) => return Ok(()),
        }
    }
}

async fn wait_cancelled(token: &CancellationToken) {
    token.wait().await;
}

fn tls_failure(code: &'static str) -> DomainError {
    DomainError::new(ErrorKind::InvalidInput, code, "tls reload rejected")
}

fn tls_internal(code: &'static str) -> DomainError {
    DomainError::new(ErrorKind::Internal, code, "tls reload state failure")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ephemeral_identity_paths() -> (std::path::PathBuf, std::path::PathBuf) {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let stamp = match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) { Ok(d) => d.as_nanos(), Err(_) => 0 };
        let dir = std::env::temp_dir().join(format!("orion-tls-ephemeral-{}-{n}-{stamp}", std::process::id()));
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
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).expect("key permissions");
        }
        (cert_path, key_path)
    }

    fn config_from(cert_path: &std::path::Path, key_path: &std::path::Path) -> ServerTlsConfig {
        ServerTlsConfig {
            cert_chain_pem: std::fs::read(cert_path).expect("cert"),
            private_key_pem: std::fs::read(key_path).expect("key"),
            client_ca_pem: None,
            min_tls_version: TlsMinVersion::default(), enable_early_data: false,
        }
    }

    #[test]
    fn pem_source_loads_and_validates() {
        let (cert_path, key_path) = ephemeral_identity_paths();
        let mut source = PemReloadSource::new(cert_path.clone(), key_path.clone());
        let loaded = source.load().expect("valid pem");
        assert_eq!(loaded, config_from(&cert_path, &key_path));
    }

    #[test]
    fn pem_source_rejects_missing_files() {
        let mut source = PemReloadSource::new("/nonexistent/cert.pem", "/nonexistent/key.pem");
        assert!(source.load().is_err());
    }

    #[test]
    fn bridge_applies_only_changed_configs() {
        let (cert_path, key_path) = ephemeral_identity_paths();
        let base = config_from(&cert_path, &key_path);
        let bridge = TlsReloadBridge::new(&base).expect("bridge");
        assert!(!bridge.sync(&base).expect("no-op"));
        assert_eq!(bridge.reload_count(), 0);
        let mut changed = base.clone();
        changed.client_ca_pem = None;
        assert!(!bridge.sync(&changed).expect("equivalent"));
        let mut invalid = base;
        invalid.cert_chain_pem = b"broken".to_vec();
        assert!(bridge.sync(&invalid).is_err());
        assert_eq!(bridge.reload_count(), 0);
    }

    #[test]
    fn signal_loop_composes_source_and_bridge() {
        let (cert_path, key_path) = ephemeral_identity_paths();
        let initial = config_from(&cert_path, &key_path);
        let bridge = TlsReloadBridge::new(&initial).expect("bridge");
        let source = PemReloadSource::new(cert_path.clone(), key_path.clone());
        let cancellation = CancellationToken::new();
        cancellation.cancel();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime
            .block_on(run_tls_reload_loop(source, &bridge, cancellation))
            .expect("exits");
        assert_eq!(bridge.reload_count(), 0);
        let candidate = PemReloadSource::new(cert_path, key_path).load().expect("candidate");
        assert!(!bridge.sync(&candidate).expect("idempotent"));
    }

    #[test]
    fn signal_reload_loop_accepts_pem_source() {
        use crate::reload::{Reloadable, run_reload_loop};
        use orion_contracts::CancellationToken;

        let (cert_path, key_path) = ephemeral_identity_paths();
        let target = Reloadable::new(config_from(&cert_path, &key_path), 0);
        let source = PemReloadSource::new(cert_path, key_path);
        let cancellation = CancellationToken::new();
        cancellation.cancel();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime
            .block_on(run_reload_loop(target, source, cancellation))
            .expect("exits");
    }
    #[test]
    fn bridge_preserves_initial_tls_policy_and_client_ca() {
        let (cert_path, key_path) = ephemeral_identity_paths();
        let cert_bytes = std::fs::read(&cert_path).expect("cert");
        let ca_bytes = std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../transport-rest/tests/corpus/tls/client-ca.pem"),
        )
        .expect("client ca");
        let initial = ServerTlsConfig {
            cert_chain_pem: cert_bytes,
            private_key_pem: std::fs::read(&key_path).expect("key"),
            client_ca_pem: Some(ca_bytes.clone()),
            min_tls_version: TlsMinVersion::Tls13,
            enable_early_data: true,
        };
        let bridge = TlsReloadBridge::new(&initial).expect("bridge");
        let mut candidate = config_from(&cert_path, &key_path);
        candidate.min_tls_version = TlsMinVersion::Tls12;
        candidate.enable_early_data = false;
        candidate.client_ca_pem = None;
        assert!(!bridge.sync(&candidate).expect("policy merge"), "policy-only drift is normalized to no-op");
        let applied = bridge.applied_config().expect("applied");
        assert_eq!(applied.min_tls_version, TlsMinVersion::Tls13);
        assert!(applied.enable_early_data);
        assert_eq!(applied.client_ca_pem, Some(ca_bytes));
    }

    #[cfg(unix)]
    #[test]
    fn pem_source_rejects_group_or_world_readable_key() {
        use std::os::unix::fs::PermissionsExt;
        let (cert_path, key_path) = ephemeral_identity_paths();
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        let mut source = PemReloadSource::new(cert_path, key_path);
        let error = source.load().expect_err("world readable key rejected");
        assert_eq!(error.code(), "TLS_KEY_PERMISSIONS");
    }

    #[cfg(all(feature = "resilience", feature = "rest", feature = "tls", feature = "toml-config"))]
    #[test]
    fn builder_tls_reload_shares_the_live_acceptor_with_https_serving() {
        use crate::builder::AppBuilder;

        let (cert_path, key_path) = ephemeral_identity_paths();
        let initial = config_from(&cert_path, &key_path);
        let bridge = TlsReloadBridge::new(&initial).expect("bridge");
        let live = bridge.acceptor();
        let app = AppBuilder::new().with_tls_reload(
            PemReloadSource::new(cert_path, key_path),
            std::sync::Arc::new(bridge),
        );
        assert!(app.tls.is_some(), "HTTPS listener uses the reloadable acceptor");
        assert!(app.reload.as_ref().and_then(|r| r.tls.as_ref()).is_some(), "reload source wired");
        assert_eq!(live.reload_count(), 0);
    }
}
