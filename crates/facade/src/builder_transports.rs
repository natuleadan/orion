//! TLS, HTTP/2 settings and streaming-hub extensions on [`AppBuilder`].

use orion_contracts::{DomainError, ErrorKind};

use crate::builder::AppBuilder;
use crate::h2_settings::H2Settings;

impl AppBuilder {
    /// Installs the application-lifetime value bag exposed to handlers and
    /// lifecycle code (off by default; handlers read it via the request).
    #[must_use]
    pub fn with_app_state(mut self, state: std::sync::Arc<crate::state::AppState>) -> Self {
        self.app_state = Some(state);
        self
    }

    /// Honors the named forwarded-for header from trusted proxies
    /// (default `x-forwarded-for`); invalid header names are ignored.
    #[must_use]
    pub fn with_proxy_header(mut self, name: impl Into<String>) -> Self {
        let name = name.into();
        if crate::proxy_trust::valid_proxy_header_name(&name) {
            self.proxy_header = Some(name.to_ascii_lowercase());
        }
        self
    }

    /// Trusts loopback peers (`127.0.0.0/8`, `::1/128`) as proxies.
    #[must_use]
    pub const fn trust_loopback(mut self) -> Self {
        self.proxy_trust.include_loopback_ranges = true;
        self
    }

    /// Trusts RFC 1918 / unique-local peers as proxies.
    #[must_use]
    pub const fn trust_private_networks(mut self) -> Self {
        self.proxy_trust.include_private_ranges = true;
        self
    }

    /// Trusts link-local peers (`169.254.0.0/16`, `fe80::/10`) as proxies.
    #[must_use]
    pub const fn trust_link_local(mut self) -> Self {
        self.proxy_trust.include_link_local_ranges = true;
        self
    }

    /// Installs the namespaced storage-backed state store exposed to
    /// handlers (off by default).
    #[must_use]
    pub fn with_shared_state_store(
        mut self,
        store: std::sync::Arc<dyn orion_contracts::CacheStore>,
        prefix: impl Into<String>,
    ) -> Self {
        self.shared_state_store = Some(crate::state::NamespacedStateStore::new(store, prefix));
        self
    }

    /// Installs a pluggable JSON codec used for inbound JSON parsing
    /// (body schema validation and JSON body extraction), when configured.
    #[must_use]
    pub fn with_json_codec(mut self, codec: std::sync::Arc<dyn orion_codec::JsonCodec>) -> Self {
        self.json_codec = Some(crate::state::JsonCodecHandle(codec));
        self
    }

    /// Installs the global error renderer consulted as the final
    /// net for handler failures on every pipeline this builder
    /// creates (returning `None` keeps the default rendering).
    #[must_use]
    pub fn with_error_handler(mut self, renderer: crate::pipeline::ErrorRendererFn) -> Self {
        self.error_renderer = Some(renderer);
        self
    }

    /// Registers a managed background service started at boot and
    /// terminated at shutdown, in registration order.
    #[must_use]
    pub fn with_service(mut self, service: std::sync::Arc<dyn orion_runtime::ManagedComponent>) -> Self {
        self.services.push(service);
        self
    }

    /// Selects panic reporting for the pipeline boundary. `LogToSink`
    /// reports panics (stable code + call-site label, never the payload)
    /// to the configured application logger sink; without a logger it
    /// stays silent. Default is silent, unchanged.
    #[must_use]
    pub fn with_panic_reporting(mut self, mode: crate::pipeline::PanicReportingMode) -> Self {
        self.panic_reporting_mode = mode;
        self
    }

    /// Registers an opt-in HTTP proxy adapter forwarding under its path
    /// prefix (off by default; upstreams are SSRF-validated per the
    /// adapter's `ProxyUpstreamPolicy`, default `PublicOnly`).
    #[must_use]
    pub fn with_http_proxy(mut self, proxy: crate::http_proxy::HttpProxyAdapter) -> Self {
        self.extra_http.push(Box::new(proxy));
        self
    }

    /// Installs the declarative rewrite table applied once at dispatch,
    /// before redirects and routing (off by default).
    #[cfg(feature = "rest")]
    #[must_use]
    pub fn with_rewrites(
        mut self,
        rewrites: orion_transport_rest::rewrite::RewriteTable,
    ) -> Self {
        self.rewrites = Some(rewrites);
        self
    }

    /// Registers an `OpenAPI` adapter (feature `openapi`).
    #[cfg(feature = "openapi")]
    #[must_use]
    pub fn with_openapi_adapter(mut self, adapter: crate::openapi_adapter::OpenApiAdapter) -> Self {
        self.extra_http.push(Box::new(adapter));
        self
    }

    /// Derives the `OpenAPI` document at `build()` from the mux route
    /// inventory and `table`, excluding `hidden_prefixes`
    /// (segment-boundary), and registers the adapter before serving.
    #[cfg(feature = "openapi")]
    #[must_use]
    pub fn with_openapi_derived(
        mut self,
        title: impl Into<String>,
        version: impl Into<String>,
        table: crate::route_policies::RouteTable,
        hidden_prefixes: &[&str],
        ui: crate::openapi_adapter::OpenApiUi,
    ) -> Self {
        self.openapi_derived = Some(crate::openapi_adapter::OpenApiDerivedConfig {
            title: title.into(),
            version: version.into(),
            table,
            hidden_prefixes: hidden_prefixes.iter().map(|prefix| String::from(*prefix)).collect(),
            ui,
        });
        self
    }

    /// Installs the security-headers policy injected at finish sites
    /// (pre-rendered for plain and TLS postures; unset keeps the
    /// transport defaults byte-identical).
    #[must_use]
    pub fn with_security_headers(mut self, policy: orion_security::SecurityHeadersPolicy) -> Self {
        self.security_headers = Some(policy);
        self
    }

    /// Installs the inbound IP admission filter enforced at early
    /// dispatch (off by default). The separate admin listener is not
    /// covered by this filter.
    #[cfg(feature = "rest")]
    #[must_use]
    pub fn with_ip_filter(mut self, policy: crate::ip_filter::IpFilterPolicy) -> Self {
        self.ip_filter = Some(std::sync::Arc::new(policy));
        self
    }

    /// Installs the declarative redirect table applied before REST dispatch.
    #[cfg(feature = "rest")]
    #[must_use]
    pub fn with_redirects(
        mut self,
        redirects: orion_transport_rest::redirect::RedirectTable,
    ) -> Self {
        self.redirects = Some(redirects);
        self
    }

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

    /// Switches kube probe payloads to JSON (`{"status":"..."}`),
    /// installing a default probe state when none was configured.
    #[must_use]
    pub fn with_kube_probe_format_json(mut self) -> Self {
        let probes = self.kube_probes.get_or_insert_with(|| std::sync::Arc::new(crate::probe_state::KubeProbeState::new()));
        probes.enable_format_json();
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

pub(crate) fn missing(what: &'static str) -> DomainError {
    DomainError::new(ErrorKind::InvalidInput, "APP_MISSING_DEPENDENCY", what)
}

#[cfg(any(not(feature = "http3"), all(unix, not(feature = "uds"))))]
pub(crate) fn unsupported(what: &'static str) -> DomainError {
    DomainError::new(ErrorKind::Unavailable, "APP_UNSUPPORTED_BIND", what)
}
