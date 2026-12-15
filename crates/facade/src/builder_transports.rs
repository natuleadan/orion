//! TLS, HTTP/2 settings and streaming-hub extensions on [`AppBuilder`].

use orion_contracts::{DomainError, ErrorKind};

use crate::builder::AppBuilder;
use crate::h2_settings::H2Settings;

impl AppBuilder {
    /// Installs the opt-in identity HTTP routes (`/register`, `/login`, `/refresh`, `/logout`, `/me`).
    #[cfg(feature = "auth")]
    #[must_use]
    pub fn with_identity_service(
        mut self,
        service: std::sync::Arc<crate::identity_routes::IdentityService>,
    ) -> Self {
        self.extra_http
            .push(Box::new(crate::identity_routes::IdentityAdapter::new(service)));
        self
    }

    /// Configures explicit HTTP/2 frame, flow-control and keep-alive settings
    /// for both cleartext `h2c` and TLS ALPN `h2` connections.
    #[must_use]
    pub const fn with_h2_settings(mut self, settings: H2Settings) -> Self {
        self.h2_settings = settings;
        self
    }

    /// Attaches an additive `O(1)` streaming operation invoker for chunked HTTP/1.1 responses.
    #[must_use]
    pub fn with_streaming_invoker<T>(mut self, invoker: std::sync::Arc<T>) -> Self
    where
        T: orion_contracts::StreamingOperationInvoker + 'static,
    {
        if self.invoker.is_none() {
            self.invoker = Some(std::sync::Arc::<T>::clone(&invoker));
        }
        self.streaming_invoker = Some(crate::route_policies::StreamingInvokerSlot(invoker));
        self
    }

    /// Attaches PEM certificate and private key material for `BindAddress::Udp` HTTP/3 serving.
    #[cfg(feature = "http3")]
    #[must_use]
    pub fn with_h3_tls_pem(mut self, cert_pem: Vec<u8>, key_pem: Vec<u8>) -> Self {
        self.h3_tls = Some((cert_pem, key_pem));
        self
    }

    /// Attaches a live-reloadable TLS acceptor so `BindAddress::Tcp` terminates TLS
    /// and dispatches ALPN `h2` or HTTP/1.1 accordingly.
    #[cfg(all(feature = "rest", feature = "tls"))]
    #[must_use]
    pub fn with_tls_acceptor(
        mut self,
        acceptor: orion_transport_rest::ReloadableTlsAcceptor,
    ) -> Self {
        self.tls = Some(acceptor);
        self
    }

    /// Installs a live [`crate::sse_hub::SseHub`] serving `GET` event streams, replay and channel limits.
    #[cfg(feature = "rest-formats")]
    #[must_use]
    pub fn with_sse_hub(mut self, hub: std::sync::Arc<crate::sse_hub::SseHub>) -> Self {
        self.sse_hub = Some(hub);
        self
    }

    /// Validates `config` and attaches a TLS acceptor to the composition root.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`InvalidInput`) when certificate or key PEM parsing fails.
    #[cfg(all(feature = "rest", feature = "tls"))]
    pub fn with_tls_config(
        mut self,
        config: &orion_transport_rest::ServerTlsConfig,
    ) -> Result<Self, DomainError> {
        let acceptor = orion_transport_rest::ReloadableTlsAcceptor::new(config).map_err(|_err| {
            DomainError::new(
                ErrorKind::InvalidInput,
                "TLS_CONFIG_INVALID",
                "invalid TLS server configuration",
            )
        })?;
        self.tls = Some(acceptor);
        Ok(self)
    }

    /// Serves Kubernetes-style probes from shared lifecycle state.
    ///
    /// `/startupz`, `/livez` (alias `/healthz`), and `/readyz` answer from
    /// `probes`; readiness flips to `503` the moment shutdown begins.
    #[must_use]
    pub fn with_kube_probes(mut self, probes: std::sync::Arc<crate::probe_state::KubeProbeState>) -> Self {
        self.kube_probes = Some(probes);
        self
    }

    /// Installs an adaptive load-shedding gate consulted before dispatch.
    #[must_use]
    pub fn with_adaptive_load_shedder(
        mut self,
        gate: std::sync::Arc<crate::load_shedder::PressureShedderGate>,
    ) -> Self {
        self.load_shedder = Some(gate);
        self
    }

    /// Feeds live operational-config updates from a reactive center into `gate`.
    #[cfg(all(feature = "resilience", feature = "toml-config"))]
    #[must_use]
    pub fn with_config_center(
        mut self,
        center: std::sync::Arc<orion_runtime::LiveConfig<crate::config_reload::OperationalConfig>>,
        gate: std::sync::Arc<crate::config_reload::FlagGateGuard>,
    ) -> Self {
        self.config_center = Some((center, gate));
        self
    }

    /// Logs through a size-rotating file sink rooted at `dir/app.log`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when the log file cannot be opened.
    pub fn with_rotating_file_log(
        mut self,
        dir: impl AsRef<std::path::Path>,
        max_bytes: u64,
        max_backups: usize,
    ) -> Result<Self, DomainError> {
        let path = dir.as_ref().join("app.log");
        let sink = orion_runtime::RotatingFileLogSink::new(path, max_bytes, max_backups).map_err(|err| {
            let detail = match err {
                orion_runtime::RuntimeError::IoError => "rotating log sink io error",
                orion_runtime::RuntimeError::LockPoisoned => "rotating log sink lock poisoned",
                _ => "rotating log sink could not be opened",
            };
            DomainError::new(ErrorKind::Internal, "LOG_SINK_OPEN_FAILED", detail)
        })?;
        let level = self
            .logger
            .as_ref()
            .map_or(orion_contracts::LogLevel::Info, crate::app_logger::AppLogger::min_level);
        self.logger = Some(crate::app_logger::AppLogger::new(
            std::sync::Arc::new(sink),
            level,
        ));
        Ok(self)
    }
}
