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

    /// Binds listeners with `SO_REUSEPORT` so several processes
    /// can share one port (prefork-style). Requires the
    /// `reuse-port` Cargo feature for the socket option itself;
    /// without it the flag is recorded but binding stays plain.
    #[must_use]
    pub const fn with_reuse_port(mut self) -> Self {
        self.reuse_port = true;
        self
    }

    /// Accepts forwarded headers from loopback peers.
    #[must_use]
    pub const fn trust_loopback(mut self) -> Self {
        self.proxy_trust = self.proxy_trust.with_flag(crate::proxy_trust::ProxyTrustConfig::LOOPBACK);
        self
    }

    /// Trusts RFC 1918 / unique-local peers as proxies.
    #[must_use]
    pub const fn trust_private_networks(mut self) -> Self {
        self.proxy_trust = self.proxy_trust.with_flag(crate::proxy_trust::ProxyTrustConfig::PRIVATE);
        self
    }

    /// Accepts forwarded headers from link-local peers.
    #[must_use]
    pub const fn trust_link_local(mut self) -> Self {
        self.proxy_trust = self.proxy_trust.with_flag(crate::proxy_trust::ProxyTrustConfig::LINK_LOCAL);
        self
    }

    /// Trusts forwarded headers arriving over Unix sockets (peer
    /// credentials still gate admission via the UDS peer policy).
    #[must_use]
    pub const fn trust_unix_sockets(mut self) -> Self {
        self.proxy_trust = self.proxy_trust.with_flag(crate::proxy_trust::ProxyTrustConfig::UNIX_SOCKET);
        self
    }

    /// Sets the cumulative proxy trust scope (loopback/private/link-local ranges).
    #[must_use]
    pub fn with_trust_scope(mut self, scope: crate::proxy_trust::TrustScope) -> Self {
        self.proxy_trust = self.proxy_trust.with_scope(scope);
        self
    }

    /// Honors forwarded headers arriving over Unix sockets (peer
    /// credentials still gate admission via the UDS peer policy).
    #[must_use]
    pub const fn with_unix_forwarding(mut self, forwarding: crate::proxy_trust::UnixForwarding) -> Self {
        self.proxy_trust = self.proxy_trust.with_unix(forwarding);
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

    /// Queues one `Link` value toward the socket-level
    /// `103 Early Hints` informational response (HTTP/1.1 only).
    #[must_use]
    pub fn with_early_hint(mut self, link_value: impl Into<String>) -> Self {
        self.early_hints.push(link_value.into());
        self
    }

    /// Skips interceptor chains for requests matching no route
    /// (CORS preflight exempt); unmatched handlers still answer.
    #[must_use]
    pub const fn with_bypass_unmatched_requests(mut self) -> Self {
        self.bypass_unmatched_requests = crate::pipeline::BypassUnmatchedRequests::On;
        self
    }

    /// Sets the default template layout applied by view rendering
    /// when a call passes no layouts.
    #[must_use]
    pub fn with_default_layout(mut self, layout: impl Into<String>) -> Self {
        self.default_layout = Some(layout.into());
        self
    }

    /// Registers an inbound content decoder for `token` (gzip stays builtin).
    #[must_use] pub fn with_request_decoder(mut self, token: impl Into<String>, decoder: crate::http_gunzip::RequestDecoderFn) -> Self { let token = token.into(); self.request_decoders.retain(|(e, _)| !e.eq_ignore_ascii_case(&token)); self.request_decoders.push((token, decoder)); self }

    /// Registers a consumer response encoder for one content
    /// coding token (e.g. `br` from the consumer's own brotli
    /// crate): negotiation then considers it alongside builtin
    /// gzip. Tokens must be valid HTTP tokens and not reserved
    /// (`gzip`, `x-gzip`, `identity`, `*`); re-registering replaces and
    /// invalid tokens are ignored. Applies to buffered responses
    /// (not chunked streaming); pair with `with_response_compression`.
    #[must_use]
    pub fn with_response_encoder(mut self, token: impl Into<String>, encoder: crate::route_policies::CodingEncoderFn) -> Self {
        let token = token.into().to_ascii_lowercase();
        let valid = !token.is_empty()
            && token.len() <= 32
            && !matches!(token.as_str(), "gzip" | "x-gzip" | "identity" | "*")
            && token.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'));
        if valid {
            let mut encoders: Vec<(String, crate::route_policies::CodingEncoderFn)> = self.response_encoders.0.iter().cloned().collect();
            encoders.retain(|(existing, _)| *existing != token); encoders.push((token, encoder)); self.response_encoders = crate::route_policies::CodingEncoders::from_vec(encoders);
        }
        self
    }

    /// Sets the default maximum inbound body size (bytes) applied
    /// when a route declares no tighter cap. Zero means unlimited.
    #[must_use]
    pub fn with_default_max_body_bytes(mut self, max_bytes: u64) -> Self {
        self.default_max_body_bytes = Some(if max_bytes == 0 { u64::MAX } else { max_bytes });
        self
    }

    /// Suppresses the writer's default security headers on socket paths.
    #[must_use]
    pub fn without_default_security_headers(mut self) -> Self { self.writer.suppress_default_security_headers = true; self }

    /// Emits a `Server` header on dispatched, streaming and correlated-error
    /// responses (pre-dispatch rejections and the admin listener keep defaults).
    #[must_use]
    pub fn with_server_header(mut self, value: Option<String>) -> Self {
        self.writer.server_header = value;
        self
    }

    /// Suppresses the default `Date` header on the same paths as [`Self::with_server_header`].
    #[must_use]
    pub const fn with_no_default_date(mut self) -> Self { self.writer.no_default_date = true; self }

    /// Suppresses the default `Content-Type` (responses without one) on the same paths.
    #[must_use]
    pub const fn with_no_default_content_type(mut self) -> Self {
        self.writer.no_default_content_type = true;
        self
    }

    /// Rejects every non-GET/HEAD method at dispatch before routing.
    #[must_use]
    pub const fn with_get_only(mut self) -> Self {
        self.get_only = true;
        self
    }

    /// Sets the maximum number of parsed `Range` elements exposed to
    /// handlers (`0` resets to the shared default).
    #[must_use]
    pub const fn with_max_ranges(mut self, max_ranges: usize) -> Self {
        self.max_ranges = max_ranges;
        self
    }

    /// Sets the Unix socket file mode applied at bind (`None` keeps `0o600`).
    #[must_use]
    pub const fn with_unix_socket_mode(mut self, mode: u32) -> Self {
        self.unix_socket_mode = Some(mode);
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

    /// Builds the TLS acceptor from PKCS#12 DER bytes (legacy PBE bundles).
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when the bundle cannot be parsed or verified.
    #[cfg(all(feature = "rest", feature = "tls"))]
    pub fn with_tls_pkcs12(
        self,
        der: &[u8],
        password: &str,
    ) -> Result<Self, DomainError> {
        let config = orion_transport_rest::server_tls_config_from_pkcs12(
            der,
            password,
            orion_transport_rest::TlsMinVersion::default(),
        )
        .map_err(|_err| {
            DomainError::new(
                ErrorKind::InvalidInput,
                "TLS_CONFIG_INVALID",
                "invalid PKCS#12 TLS configuration",
            )
        })?;
        self.with_tls_config(&config)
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

    /// Installs a pressure load-shedding gate consulted before dispatch.
    #[must_use]
    pub fn with_pressure_shedder(
        mut self,
        gate: std::sync::Arc<crate::load_shedder::PressureShedderGate>,
    ) -> Self {
        self.load_shedder = Some(gate);
        self
    }

    /// Feeds live operational-config updates from a reactive handle into `gate`.
    #[cfg(all(feature = "resilience", feature = "toml-config"))]
    #[must_use]
    pub fn with_config_handle(
        mut self,
        handle: std::sync::Arc<orion_runtime::LiveConfig<crate::config_reload::OperationalConfig>>,
        gate: std::sync::Arc<crate::config_reload::FlagGateGuard>,
    ) -> Self {
        self.config_handle = Some((handle, gate));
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
