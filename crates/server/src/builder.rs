//! Composition root with explicit start modes and injectable wiring.
//!
//! The builder is the only place where transports, policies and the operation
//! port are assembled. Every dependency is explicit and feature-gated, so a
//! consumer never pays for a transport it did not select.

use std::net::SocketAddr;
use std::sync::Arc;

use orion_contracts::{
    BoxFuture, CancellationToken, DomainError, OperationInvoker, OperationOutput,
};
use crate::route_policies::HttpsPolicy;
use crate::server_config::{BindAddress, StartMode};
#[cfg(all(feature = "resilience", feature = "toml-config"))]
use crate::config_reload::OperationalConfig;
#[cfg(all(feature = "resilience", feature = "toml-config"))]
use orion_resilience::RateLimiter;

use orion_mux::mux::ProtocolMux;
use crate::pipeline::Pipeline;

#[path = "builder_auth_ext.rs"]
mod auth_ext_impl;

#[path = "builder_resilience_ext.rs"]
mod resilience_ext;

#[path = "builder_container_ext.rs"]
mod container_ext;

/// Explicit composition root for an Orion application.
#[expect(clippy::struct_excessive_bools, reason = "independent builder toggles on a wide composition struct")]
pub struct AppBuilder {
    mode: StartMode, bind: Option<BindAddress>, admin_bind: Option<SocketAddr>, pub(crate) admin_max_connections: usize, pub(crate) admin_max_body_bytes: usize, pub(crate) profile_cooldown_secs: u64, pub(crate) profiler: Option<Arc<dyn crate::profiling::ProfileCapturePort>>, pub(crate) span_flush_interval_ms: u64, pub(crate) admin_authorizer: Option<Arc<dyn crate::admin_auth::AdminAuthorizer>>,
    probe_config: Option<orion_mux::mux::ProbeConfig>, admission: Option<crate::admission::ConnectionAdmission>,
    #[cfg(feature = "auth")]
    auth: Option<Arc<orion_auth::AuthRouter>>,
    #[cfg(feature = "auth")]
    basic_realm: Option<String>, pub(crate) auth_challenge_extras: crate::route_policies::ChallengeExtrasOwned, pub(crate) early_hints: Vec<String>,
    csrf_signing_key: Option<[u8; 32]>, pub(crate) panic_reporting_mode: crate::pipeline::PanicReportingMode, auth_challenge_mode: crate::route_policies::AuthChallengeMode, request_id_mode: crate::route_policies::RequestIdMode, #[cfg(feature = "openapi")] pub(crate) openapi_derived: Option<crate::openapi_adapter::OpenApiDerivedConfig>, pub(crate) response_time_header_mode: orion_contracts::ResponseTimeHeaderMode, pub(crate) csrf_cookie_mode: Option<orion_security::CsrfCookieMode>, pub(crate) csrf_unsigned_opt_out: bool, pub(crate) csrf_token_ttl_secs: Option<u64>, pub(crate) csrf_same_site: Option<orion_security::CsrfSameSite>, pub(crate) csp_nonce_entropy: Option<crate::pipeline::csp_nonce::SharedCspEntropy>, pub(crate) request_decoders: Vec<(String, crate::http_gunzip::RequestDecoderFn)>,
    gzip_threshold_bytes: Option<usize>,
    #[cfg(feature = "wss")]
    wss: Option<Arc<crate::wss_gateway::WssGateway>>,
    #[cfg(all(feature = "resilience", feature = "toml-config"))]
    operational: Option<OperationalConfig>,
    https_policy: HttpsPolicy,
    metrics: Option<Arc<crate::admission::ProviderVitals>>,
    #[cfg(feature = "resilience")]
    pub(crate) access_log: Option<crate::access_log::AccessLogRuntime>, #[cfg(feature = "resilience")] pub(crate) access_log_subject_mode: crate::access_log::AccessLogSubjectMode, #[cfg(feature = "resilience")] pub(crate) access_log_format: crate::access_log::AccessLogFormat, #[cfg(feature = "resilience")] pub(crate) access_log_redirect_level: crate::access_log::RedirectLogLevel, pub(crate) access_log_extra_fields: Vec<(String, crate::access_log::AccessLogExtraFieldProvider)>, pub(crate) access_log_excluder: Option<crate::access_log::AccessLogExcluder>, pub(crate) access_log_completion_hook: Option<crate::access_log::AccessLogCompletionHook>,
    #[cfg(feature = "rest")]
    pub(crate) not_found_handler: Option<crate::route_policies::HandlerSlot<crate::route_policies::NotFoundHandlerFn>>, #[cfg(feature = "rest")] pub(crate) redirects: Option<orion_transport_rest::redirect::RedirectTable>, #[cfg(feature = "rest")] pub(crate) rewrites: Option<orion_transport_rest::rewrite::RewriteTable>, pub(crate) security_headers: Option<orion_security::SecurityHeadersPolicy>, #[cfg(feature = "rest")] pub(crate) ip_filter: Option<crate::ip_filter::SharedIpFilterPolicy>, pub(crate) app_state: Option<Arc<crate::state::AppState>>, pub(crate) services: Vec<Arc<dyn orion_runtime::ManagedComponent>>, pub(crate) shared_state_store: Option<crate::state::NamespacedStateStore>, pub(crate) proxy_header: Option<String>, pub(crate) proxy_trust: crate::proxy_trust::ProxyTrustConfig, pub(crate) json_codec: Option<crate::state::JsonCodecHandle>, pub(crate) error_renderer: Option<crate::pipeline::ErrorRendererFn>, pub(crate) default_layout: Option<String>, pub(crate) default_max_body_bytes: Option<u64>, pub(crate) writer: crate::route_policies::WriterPolicy, pub(crate) response_encoders: crate::route_policies::CodingEncoders, pub(crate) get_only: bool, pub(crate) max_ranges: usize, pub(crate) unix_socket_mode: Option<u32>, pub(crate) bypass_unmatched_requests: crate::pipeline::BypassUnmatchedRequests,
    #[cfg(feature = "rest")]
    pub(crate) method_not_allowed_handler: Option<crate::route_policies::HandlerSlot<crate::route_policies::MethodNotAllowedHandlerFn>>,
    #[cfg(feature = "resilience")]
    pub(crate) access_log_slow_threshold_ms: Option<u64>,
    #[cfg(feature = "resilience")]
    pub(crate) access_log_sse_slow_threshold_ms: Option<u64>,
    #[cfg(feature = "rest-formats")] pub(crate) formats_policy: crate::formats_policy::FormatsPolicy, #[cfg(feature = "resilience")] pub(crate) span_exporter: Option<crate::server_span::SpanRuntime>, pub(crate) stats_reporter: Option<Arc<crate::stats_reporter::StatsReporter>>,
    #[cfg(feature = "resilience")]
    pub(crate) logger: Option<crate::app_logger::AppLogger>,
    #[cfg(feature = "resilience")]
    pub(crate) health_probes: Vec<(String, Arc<dyn orion_contracts::HealthProbe + Send + Sync>)>,
    pub(crate) metrics_registry: Option<Arc<orion_contracts::metrics_registry::InstrumentCatalog>>, pub(crate) metrics_opt_ins: crate::route_policies::MetricsOptIns, pub(crate) slo_window: Option<(u64, u32)>,
    mux: ProtocolMux, pub(crate) extra_http: Vec<Box<dyn orion_mux::mux::HttpProtocolAdapter>>,
    pub(crate) invoker: Option<Arc<dyn OperationInvoker>>, pub(crate) streaming_invoker: Option<crate::route_policies::StreamingInvokerSlot>, factory: Arc<dyn Fn() -> Pipeline + Send + Sync>,
    shared_guards: crate::shared::SharedGuards,
    cancellation: CancellationToken, pub(crate) shutdown_drain_ms: u64, pub(crate) health_probe_timeout_ms: u64,
    pub(crate) transport_family: Option<crate::transport_profile::TransportFamily>, pub(crate) transport_profile: Option<crate::transport_profile::TransportProfile>,
    hooks: Option<Arc<orion_runtime::HookRegistry>>, request_scope: Option<Arc<crate::scoped_providers::ScopedProviderRegistry>>, breaker_observer: Option<Arc<dyn orion_resilience::BreakerObserver>>, pub(crate) response_compression: bool, pub(crate) compression_level: orion_codec::CompressionLevel, pub(crate) accept_control: Option<std::sync::Arc<crate::tcp_accept::AcceptControl>>, pub(crate) tcp_accept_options: crate::tcp_accept::TcpAcceptOptions,
    uds_peer_policy: Option<orion_mux::peer_auth::UdsPeerPolicy>,
    timeouts: crate::server_config::ServerTimeouts, pub(crate) timeout_exempt_paths: Vec<String>, pub(crate) h2_settings: crate::h2_settings::H2Settings, pub(crate) reuse_port: bool,
    pub(crate) http_limits: crate::server_config::HttpLimits, pub(crate) dispatch_profile: crate::server_config::DispatchProfile, pub(crate) header_case: crate::server_config::HeaderCasePolicy,
    pub(crate) connection_lifetime: crate::server_config::ConnectionLifetime, pub(crate) call_metadata_mode: crate::metadata_mode::CallMetadataMode, pub(crate) closing_behavior: crate::server_config::ClosingBehavior,
    #[cfg(feature = "http3")]
    pub(crate) h3_tls: Option<(Vec<u8>, Vec<u8>)>,
    #[cfg(all(feature = "rest", feature = "tls"))]
    pub(crate) tls: Option<orion_transport_rest::ReloadableTlsAcceptor>,
    #[cfg(feature = "rest-formats")]
    pub(crate) sse_hub: Option<Arc<crate::sse_hub::SseHub>>,
    container: Option<orion_runtime::ProviderCatalog>,
    pub(crate) container_overrides: Vec<container_ext::ProviderOverride>,
    #[cfg(all(feature = "resilience", feature = "toml-config"))]
    pub(crate) reload: Option<crate::app_reload::ReloadConfig>,
    #[cfg(all(feature = "resilience", feature = "toml-config"))]
    pub(crate) live_config: Option<Arc<crate::config_reload::FlagGateGuard>>, pub(crate) kube_probes: Option<Arc<crate::probe_state::KubeProbeState>>, pub(crate) load_shedder: Option<Arc<crate::load_shedder::PressureShedderGate>>, #[cfg(all(feature = "resilience", feature = "toml-config"))] pub(crate) config_handle: Option<(Arc<orion_runtime::LiveConfig<crate::config_reload::OperationalConfig>>, Arc<crate::config_reload::FlagGateGuard>)>,
}
impl Default for AppBuilder {
    fn default() -> Self {
        Self {
            mode: StartMode::Serve, bind: None,
            probe_config: None, admission: None, https_policy: HttpsPolicy::Optional, metrics: None,
            #[cfg(feature = "auth")]
            auth: None,
            #[cfg(feature = "auth")]
            basic_realm: None, auth_challenge_extras: crate::route_policies::ChallengeExtrasOwned::default(), early_hints: Vec::new(), csrf_signing_key: None, csrf_cookie_mode: None, csrf_unsigned_opt_out: false, csrf_token_ttl_secs: None, csrf_same_site: None, csp_nonce_entropy: None, request_decoders: Vec::new(), panic_reporting_mode: crate::pipeline::PanicReportingMode::Silent, auth_challenge_mode: crate::route_policies::AuthChallengeMode::PresentedBasicOnly, request_id_mode: crate::route_policies::RequestIdMode::HonorClient, #[cfg(feature = "openapi")] openapi_derived: None, response_time_header_mode: orion_contracts::ResponseTimeHeaderMode::Off,
            gzip_threshold_bytes: None,
            #[cfg(feature = "wss")]
            wss: None,
            #[cfg(all(feature = "resilience", feature = "toml-config"))]
            operational: None,
            admin_bind: None, admin_max_connections: 0, admin_max_body_bytes: 0, profile_cooldown_secs: 0, profiler: None, span_flush_interval_ms: 0, admin_authorizer: None,
            #[cfg(feature = "resilience")]
            access_log: None, #[cfg(feature = "resilience")] access_log_subject_mode: crate::access_log::AccessLogSubjectMode::Omit, access_log_format: crate::access_log::AccessLogFormat::KeyValue, #[cfg(feature = "resilience")] access_log_redirect_level: crate::access_log::RedirectLogLevel::Info, access_log_extra_fields: Vec::new(), access_log_excluder: None, access_log_completion_hook: None,
            #[cfg(feature = "rest")]
            not_found_handler: None, #[cfg(feature = "rest")] redirects: None, #[cfg(feature = "rest")] rewrites: None, security_headers: None, #[cfg(feature = "rest")] ip_filter: None, app_state: None, services: Vec::new(), shared_state_store: None, json_codec: None, error_renderer: None, default_layout: None, default_max_body_bytes: None, writer: crate::route_policies::WriterPolicy::default(), response_encoders: crate::route_policies::CodingEncoders::default(), get_only: false, max_ranges: 0, unix_socket_mode: None, bypass_unmatched_requests: crate::pipeline::BypassUnmatchedRequests::Off, proxy_header: None, proxy_trust: crate::proxy_trust::ProxyTrustConfig::default(),
            #[cfg(feature = "rest")]
            method_not_allowed_handler: None,
            #[cfg(feature = "resilience")]
            access_log_slow_threshold_ms: None,
            #[cfg(feature = "resilience")]
            access_log_sse_slow_threshold_ms: None,
            #[cfg(feature = "rest-formats")] formats_policy: crate::formats_policy::FormatsPolicy::default(), #[cfg(feature = "resilience")] span_exporter: None, stats_reporter: None,
            #[cfg(feature = "resilience")]
            logger: None,
            #[cfg(feature = "resilience")]
            health_probes: Vec::new(),
            metrics_registry: None, metrics_opt_ins: crate::route_policies::MetricsOptIns::default(), accept_control: None, tcp_accept_options: crate::tcp_accept::TcpAcceptOptions::default(), slo_window: None,
            mux: ProtocolMux::new(), extra_http: Vec::new(),
            invoker: None, streaming_invoker: None, factory: Arc::new(Pipeline::new),
            shared_guards: crate::shared::SharedGuards::new(),
            cancellation: CancellationToken::new(), shutdown_drain_ms: crate::server_config::ServerTimeouts::default().shutdown_drain_ms, health_probe_timeout_ms: 0,
            timeouts: crate::server_config::ServerTimeouts::default(), timeout_exempt_paths: Vec::new(), h2_settings: crate::h2_settings::H2Settings::default(), reuse_port: false,
            http_limits: crate::server_config::HttpLimits::default(), dispatch_profile: crate::server_config::DispatchProfile::default(), header_case: crate::server_config::HeaderCasePolicy::default(),
            connection_lifetime: crate::server_config::ConnectionLifetime::default(), call_metadata_mode: crate::metadata_mode::CallMetadataMode::default(), closing_behavior: crate::server_config::ClosingBehavior::default(),
            #[cfg(feature = "http3")]
            h3_tls: None,
            #[cfg(all(feature = "rest", feature = "tls"))]
            tls: None,
            #[cfg(feature = "rest-formats")]
            sse_hub: None,
            hooks: None, uds_peer_policy: None, request_scope: None, breaker_observer: None, response_compression: false, compression_level: orion_codec::CompressionLevel::Default,
            container: None, container_overrides: Vec::new(), transport_family: None, transport_profile: None,
            #[cfg(all(feature = "resilience", feature = "toml-config"))]
            reload: None,
            #[cfg(all(feature = "resilience", feature = "toml-config"))]
            live_config: None, kube_probes: None, load_shedder: None, #[cfg(all(feature = "resilience", feature = "toml-config"))] config_handle: None,
        }
    }
}
impl AppBuilder {
    /// Starts a builder with no configured policies.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
    /// Selects the start mode.
    #[must_use]
    pub const fn with_mode(mut self, mode: StartMode) -> Self { self.mode = mode; self }
    /// Selects the listener address.
    #[must_use]
    pub fn with_bind(mut self, bind: BindAddress) -> Self { self.bind = Some(bind); self }
    /// Adds a dedicated administrative probe listener.
    #[must_use]
    pub const fn with_admin_bind(mut self, addr: SocketAddr) -> Self { self.admin_bind = Some(addr); self }

    /// Sets the probe configuration used by the admin listener,
    /// including injected `/_version` metadata.
    #[must_use]
    pub fn with_probe_config(mut self, config: orion_mux::mux::ProbeConfig) -> Self { self.probe_config = Some(config); self }

    /// Installs orthogonal socket and in-flight request limits.
    #[must_use]
    pub fn with_admission(mut self, admission: crate::admission::ConnectionAdmission) -> Self { self.admission = Some(admission); self }

    /// Registers the WSS upgrade gateway enforced before format dispatch.
    #[cfg(feature = "wss")]
    #[must_use]
    pub fn with_wss_gateway(mut self, gateway: Arc<crate::wss_gateway::WssGateway>) -> Self {
        self.wss = Some(gateway);
        self
    }

    /// Redirects plain HTTP to HTTPS with `308`.
    #[must_use]
    pub const fn with_https_redirect(mut self) -> Self { self.https_policy = HttpsPolicy::Required; self }

    /// Applies operational limits from a validated TOML-backed configuration.
    #[cfg(all(feature = "resilience", feature = "toml-config"))]
    #[must_use]
    pub fn with_operational_config(mut self, config: OperationalConfig) -> Self {
        self.operational = Some(config);
        self
    }

    /// Exports one automatic server span per dispatched request to `exporter`.
    #[cfg(feature = "resilience")]
    #[must_use]
    pub fn with_span_exporter(mut self, exporter: Arc<dyn orion_contracts::observe::SpanExporter + Send + Sync>) -> Self {
        self.span_exporter = Some(crate::server_span::SpanRuntime::all(exporter));
        self
    }

    /// Exports server spans sampled at `rate` (deterministic by span id).
    #[cfg(feature = "resilience")]
    #[must_use]
    pub fn with_span_exporter_sampled(mut self, exporter: Arc<dyn orion_contracts::observe::SpanExporter + Send + Sync>, rate: orion_contracts::SampleRate) -> Self {
        self.span_exporter = Some(crate::server_span::SpanRuntime::new(exporter, rate));
        self
    }

    /// Attaches a process stats reporter sampled into the admin `/metrics` body on every scrape.
    #[must_use]
    pub fn with_stats_reporter(mut self, reporter: Arc<crate::stats_reporter::StatsReporter>) -> Self { self.stats_reporter = Some(reporter); self }

    /// Registers a provider health source exposed as `/_metrics`.
    #[must_use]
    pub fn with_metrics(mut self, metrics: Arc<crate::admission::ProviderVitals>) -> Self { self.metrics = Some(metrics); self }

    /// Registers a protocol adapter on the mux.
    #[must_use]
    pub fn with_mux(mut self, mux: ProtocolMux) -> Self {
        self.mux = mux;
        self
    }

    /// Registers the operation invoker.
    #[must_use]
    pub fn with_invoker(mut self, invoker: Arc<dyn OperationInvoker>) -> Self {
        self.invoker = Some(invoker);
        self
    }

    /// Replaces the per-request pipeline factory.
    #[must_use]
    pub fn with_pipeline_factory(
        mut self,
        factory: Arc<dyn Fn() -> Pipeline + Send + Sync>,
    ) -> Self {
        self.factory = factory;
        self
    }

    /// Attaches request-scoped providers to every pipeline the factory builds.
    #[must_use]
    pub fn with_request_scope(mut self, registry: Arc<crate::scoped_providers::ScopedProviderRegistry>) -> Self { self.request_scope = Some(registry); self }

    /// Enables gzip response compression when clients accept it.
    #[must_use]
    pub fn with_response_compression(mut self) -> Self { self.response_compression = true; self }

    /// Pauses and resumes TCP acceptance through `control` without closing the listener.
    #[must_use]
    pub fn with_accept_control(mut self, control: std::sync::Arc<crate::tcp_accept::AcceptControl>) -> Self { self.accept_control = Some(control); self }

    /// Sets the per-socket options applied to every accepted TCP connection.
    #[must_use]
    pub fn with_tcp_accept_options(mut self, options: crate::tcp_accept::TcpAcceptOptions) -> Self { self.tcp_accept_options = options; self }

    /// Shares a cancellation token with the composed application.
    #[must_use]
    pub fn with_cancellation(mut self, cancellation: CancellationToken) -> Self {
        self.cancellation = cancellation;
        self
    }

    /// Sets the Unix socket peer allowlist used by `BindAddress::Unix`.
    #[must_use]
    pub fn with_uds_peer_policy(mut self, policy: orion_mux::peer_auth::UdsPeerPolicy) -> Self {
        self.uds_peer_policy = Some(policy);
        self
    }

    /// Registers the lifecycle hook registry emitted on startup and shutdown.
    #[must_use]
    pub fn with_hooks(mut self, hooks: Arc<orion_runtime::HookRegistry>) -> Self {
        self.hooks = Some(hooks);
        self
    }

    /// Installs opt-in HTTP/1 wire limits for the request head (defaults match current bounds).
    #[must_use] pub const fn with_http_limits(mut self, limits: crate::server_config::HttpLimits) -> Self { self.http_limits = limits; self }
    /// Selects the per-request dispatch isolation profile (`Isolated` by default).
    #[must_use] pub const fn with_dispatch_profile(mut self, profile: crate::server_config::DispatchProfile) -> Self { self.dispatch_profile = profile; self }
    /// Selects the response header-name casing policy (`Lowercase` by default).
    #[must_use] pub const fn with_header_case(mut self, case: crate::server_config::HeaderCasePolicy) -> Self { self.header_case = case; self }
    /// Enables an opt-in lifetime cap for persistent HTTP/1.x connections.
    #[must_use] pub const fn with_connection_lifetime(mut self, lifetime: crate::server_config::ConnectionLifetime) -> Self { self.connection_lifetime = lifetime; self }

    /// Installs explicit HTTP/read/write/request phase timeouts for serving paths.
    #[must_use]
    pub const fn with_timeouts(mut self, timeouts: crate::server_config::ServerTimeouts) -> Self {
        self.timeouts = timeouts;
        self.shutdown_drain_ms = timeouts.shutdown_drain_ms;
        self
    }

    /// Registers a [`orion_runtime::ProviderCatalog`] validated and eagerly initialized on `build()`.
    #[must_use]
    pub fn with_service_container(mut self, container: orion_runtime::ProviderCatalog) -> Self {
        self.container = Some(container);
        self
    }


    /// Validates the composition and produces a runnable [`App`].
    ///
    /// # Errors
    /// Returns [`DomainError`] when the listener, invoker, or eager DI verification fails.
    pub fn build(mut self) -> Result<App, DomainError> {
        if self.mode.serves() && self.bind.is_none() { return Err(missing("listener address")); }
        if let Some(admin) = self.admin_bind {
            crate::admin_auth::validate_admin_bind(admin, self.admin_authorizer.as_ref())?;
        }
        if self.mode != StartMode::Embedded && self.invoker.is_none() { return Err(missing("operation invoker")); }
        if self.csrf_cookie_mode.is_some() && self.csrf_signing_key.is_none() && !self.csrf_unsigned_opt_out {
            return Err(DomainError::new(orion_contracts::ErrorKind::InvalidInput, "CSRF_SIGNING_KEY_REQUIRED", "csrf cookie issuance requires a signing key or explicit unsigned opt-out"));
        }
        let overrides_pending = !self.container_overrides.is_empty();
        let built_container = match self.container.take() {
            Some(mut container) => {
                self.apply_container_overrides(&mut container).map_err(DomainError::from)?;
                container.build_eager().map_err(DomainError::from)?;
                Some(Arc::new(std::sync::Mutex::new(container)))
            }
            None if overrides_pending => return Err(missing("service container for provider overrides")),
            None => None,
        };
        let base_factory = Arc::clone(&self.factory);
        let (unshared_factory, admission, trusted_proxies, live_trusted_proxies, mut shared_guards) =
            self.compose_guards_and_config(base_factory); #[cfg(all(feature = "resilience", feature = "toml-config"))] let live_gate_snapshot = self.live_config.clone().or_else(|| self.reload.as_ref().and_then(|cfg| cfg.config.as_ref().map(|(_, gate)| Arc::clone(gate)))).or_else(|| self.config_handle.as_ref().map(|(_, gate)| Arc::clone(gate))); #[cfg(all(feature = "resilience", feature = "toml-config"))] let operational_snapshot = self.operational.clone().or_else(|| live_gate_snapshot.as_ref().map(|gate| gate.config()));
        let profile = self.transport_profile.take().or_else(|| self.transport_family.map(crate::transport_profile::TransportProfile::for_family));
        if let Some(ref profile) = profile { if self.transport_family.is_none() { self.transport_family = Some(profile.family()); } shared_guards.fill_missing(profile.shared_guards()); }
        let shared = Arc::new(shared_guards);
        let outcome_metrics = crate::route_policies::TelemetryOptIns { metrics: self.metrics_opt_ins, registry: self.metrics_registry.is_some(), slo: self.slo_window.is_some(), vitals: self.metrics.is_some() }.enabled();
        let family_factory = crate::transport_quotas::apply_family_and_profile(unshared_factory, self.transport_family, profile);
        let request_scope = self.request_scope.clone(); let factory_breaker_observer = self.breaker_observer.clone();
        let bypass_unmatched_requests = self.bypass_unmatched_requests; let csrf_signing_key = self.csrf_signing_key; let auth_challenge_mode = self.auth_challenge_mode; let factory_app_state = self.app_state.clone(); let factory_json_codec = self.json_codec.clone(); let factory_error_renderer = self.error_renderer.clone(); let factory_max_body = self.default_max_body_bytes; let factory_default_layout = self.default_layout.clone(); let csrf_cookie_mode = self.csrf_cookie_mode; let csrf_token_ttl_secs = self.csrf_token_ttl_secs; let csrf_same_site = self.csrf_same_site; let csrf_unsigned_opt_out = self.csrf_unsigned_opt_out; let csp_nonce_entropy = self.csp_nonce_entropy.clone();
        let panic_sink = match self.panic_reporting_mode { crate::pipeline::PanicReportingMode::LogToSink => self.logger.as_ref().map(crate::app_logger::AppLogger::sink), crate::pipeline::PanicReportingMode::Silent => None };
        let factory: Arc<dyn Fn() -> Pipeline + Send + Sync> = Arc::new(move || {
            let pipeline = family_factory().with_shared_bundle(&shared).with_request_scope_opt(request_scope.clone());
            let pipeline = match csrf_signing_key { Some(key) => pipeline.with_csrf_signing_key(key), None => pipeline }; let pipeline = match csrf_cookie_mode { Some(mode) => pipeline.with_csrf_cookie_issuance(mode), None => pipeline }; let pipeline = if csrf_unsigned_opt_out { pipeline.with_unsigned_csrf_tokens() } else { pipeline }; let pipeline = match csrf_token_ttl_secs { Some(ttl) => pipeline.with_csrf_token_ttl(ttl), None => pipeline }; let pipeline = match csrf_same_site { Some(site) => pipeline.with_csrf_cookie_same_site(site), None => pipeline };
            let pipeline = match &csp_nonce_entropy { Some(entropy) => pipeline.with_csp_nonce_entropy(Arc::clone(entropy)), None => pipeline };
            let pipeline = match &factory_breaker_observer { Some(observer) => pipeline.with_breaker_observer(Arc::clone(observer)), None => pipeline };
            let pipeline = pipeline.with_auth_challenge_mode(auth_challenge_mode);
            let pipeline = if bypass_unmatched_requests == crate::pipeline::BypassUnmatchedRequests::On { pipeline.with_bypass_unmatched_requests() } else { pipeline };
            let pipeline = match &factory_app_state { Some(state) => pipeline.with_app_state(Arc::clone(state)), None => pipeline };
            let pipeline = match &factory_json_codec { Some(codec) => pipeline.with_json_codec(Arc::clone(&codec.0)), None => pipeline };
            let pipeline = match &factory_error_renderer { Some(renderer) => pipeline.with_error_renderer(Arc::clone(renderer)), None => pipeline };
            let pipeline = match factory_max_body { Some(cap) => pipeline.with_max_body_bytes(cap), None => pipeline };
            let pipeline = match &factory_default_layout { Some(layout) => pipeline.with_default_layout(layout.clone()), None => pipeline };
            let pipeline = match &panic_sink { Some(sink) => pipeline.with_panic_reporting(crate::pipeline::PanicReporting::LogToSink(Arc::clone(sink))), None => pipeline };
            if outcome_metrics { pipeline.with_outcome_metrics() } else { pipeline }
        });
        #[cfg(feature = "openapi")] if let Some(derived) = self.openapi_derived.take() { self.extra_http.push(Box::new(crate::openapi_derive::build_derived_adapter(&self.mux, &derived)?)); }
        let mut mux = self.mux;
        crate::http_adapters::register_extra(&mut mux, self.extra_http);
        Ok(App {
            started_at: std::time::Instant::now(), #[cfg(all(feature = "resilience", feature = "toml-config"))] operational_config: operational_snapshot, mode: self.mode,
            bind: self.bind,
            admin_bind: self.admin_bind, admin_max_connections: self.admin_max_connections, admin_max_body_bytes: self.admin_max_body_bytes, profile_cooldown_secs: self.profile_cooldown_secs, profiler: self.profiler, span_flush_interval_ms: self.span_flush_interval_ms, admin_authorizer: self.admin_authorizer.clone(),
            probe_config: self.probe_config,
            admission,
            #[cfg(feature = "auth")]
            auth: self.auth,
            #[cfg(feature = "auth")]
            basic_realm: self.basic_realm.clone(), auth_challenge_extras: self.auth_challenge_extras.clone(), early_hints: self.early_hints.clone(), auth_challenge_mode: self.auth_challenge_mode, request_id_mode: self.request_id_mode, response_time_header_mode: self.response_time_header_mode,
            gzip_threshold_bytes: self.gzip_threshold_bytes,
            #[cfg(feature = "wss")]
            wss: self.wss,
            metrics: self.metrics,
            mux: Arc::new(mux), invoker: self.invoker, streaming_invoker: self.streaming_invoker, factory,
            https_policy: self.https_policy,
            access_log: self.access_log.clone(),
            span_exporter: self.span_exporter.clone(),
            stats_reporter: self.stats_reporter.clone(), default_layout: self.default_layout.clone(), writer: self.writer.clone(), get_only: self.get_only, max_ranges: self.max_ranges, unix_socket_mode: self.unix_socket_mode,
            logger: self.logger.clone(),
            health_probes: crate::health_probes::RegisteredHealthProbes(Arc::from(self.health_probes)),
            metrics_registry: self.metrics_registry.clone(), metrics_opt_ins: self.metrics_opt_ins, response_compression: self.response_compression, response_encoders: self.response_encoders.clone(), request_decoders: self.request_decoders.clone(), compression_level: self.compression_level, accept_control: self.accept_control, tcp_accept_options: self.tcp_accept_options, slo_window: self.slo_window,
            cancellation: self.cancellation,
            shutdown_drain_ms: self.shutdown_drain_ms, health_probe_timeout_ms: self.health_probe_timeout_ms,
            timeouts: self.timeouts, http_limits: self.http_limits, dispatch_profile: self.dispatch_profile, header_case: self.header_case, connection_lifetime: self.connection_lifetime, call_metadata_mode: self.call_metadata_mode, closing_behavior: self.closing_behavior,
            timeout_exempt_paths: self.timeout_exempt_paths.clone(), reuse_port: self.reuse_port,
            h2_settings: self.h2_settings,
            #[cfg(feature = "http3")]
            h3_tls: self.h3_tls,
            #[cfg(all(feature = "rest", feature = "tls"))]
            tls: self.tls,
            #[cfg(feature = "rest-formats")] formats_policy: self.formats_policy, #[cfg(feature = "rest-formats")] sse_hub: self.sse_hub,
            hooks: self.hooks,
            uds_peer_policy: self.uds_peer_policy,
            #[cfg(all(feature = "resilience", feature = "toml-config"))]
            reload: self.reload,
            trusted_proxies, proxy_header: self.proxy_header.clone(), proxy_trust: self.proxy_trust,
            live_trusted_proxies, kube_probes: self.kube_probes.clone(), load_shedder: self.load_shedder.clone(), #[cfg(feature = "rest")] redirects: self.redirects.clone().unwrap_or_default(), #[cfg(feature = "rest")] rewrites: self.rewrites.clone().unwrap_or_default(), security_headers: self.security_headers.clone(), #[cfg(feature = "rest")] ip_filter: self.ip_filter.clone(), #[cfg(feature = "rest")] not_found_handler: self.not_found_handler.clone(), state_bag: self.app_state.clone(), services: if self.services.is_empty() { None } else { Some(Arc::new(orion_runtime::ComponentRegistry::from_services(std::mem::take(&mut self.services)))) }, service_container: built_container, shared_state_store: self.shared_state_store.clone(), json_codec: self.json_codec.clone(), service_lifecycle: tokio::sync::Mutex::new(()), #[cfg(feature = "rest")] method_not_allowed_handler: self.method_not_allowed_handler.clone(), #[cfg(all(feature = "resilience", feature = "toml-config"))] config_handle: self.config_handle.clone(), #[cfg(all(feature = "resilience", feature = "toml-config"))] live_gate: live_gate_snapshot,
        })
    }

    #[expect(clippy::type_complexity, reason = "internal composition tuple")]
    fn compose_guards_and_config(
        &self,
        base_factory: Arc<dyn Fn() -> Pipeline + Send + Sync>,
    ) -> (
        Arc<dyn Fn() -> Pipeline + Send + Sync>,
        Option<crate::admission::ConnectionAdmission>,
        Vec<String>,
        Option<crate::proxy_trust::LiveTrustedProxies>,
        crate::shared::SharedGuards,
    ) {
        #[cfg(all(feature = "resilience", feature = "toml-config"))]
        let live_gate = self
            .live_config
            .clone()
            .or_else(|| self.reload.as_ref().and_then(|cfg| cfg.config.as_ref().map(|(_, gate)| Arc::clone(gate))))
            .or_else(|| self.config_handle.as_ref().map(|(_, gate)| Arc::clone(gate)));
        #[cfg(all(feature = "resilience", feature = "toml-config"))]
        let operational = self
            .operational
            .clone()
            .or_else(|| live_gate.as_ref().map(|gate| gate.config()));
        #[cfg(all(feature = "resilience", feature = "toml-config"))]
        let trusted_proxies = operational
            .as_ref()
            .map(|config| config.trusted_proxies().to_vec())
            .unwrap_or_default();
        #[cfg(not(all(feature = "resilience", feature = "toml-config")))]
        let trusted_proxies = Vec::new();
        #[cfg(all(feature = "resilience", feature = "toml-config"))]
        let live_trusted_proxies = live_gate
            .as_ref()
            .map(|_| Arc::new(std::sync::RwLock::new((trusted_proxies.clone(), crate::proxy_trust::parse_trusted_cidrs(&trusted_proxies)))));
        #[cfg(not(all(feature = "resilience", feature = "toml-config")))]
        let live_trusted_proxies: Option<crate::proxy_trust::LiveTrustedProxies> = None;
        #[cfg(all(feature = "resilience", feature = "toml-config"))]
        let admission = self.admission.clone().or_else(|| {
            operational.as_ref().map(|config| {
                crate::admission::ConnectionAdmission::new(
                    config.max_connections(),
                    config.max_concurrent_requests(),
                )
            })
        });
        #[cfg(not(all(feature = "resilience", feature = "toml-config")))]
        let admission = self.admission.clone();
        #[cfg(all(feature = "resilience", feature = "toml-config"))]
        let toml_limiter_slot = operational.as_ref().map(|config| {
            Arc::new(std::sync::Mutex::new(RateLimiter::new(config.rate_limit_per_minute(), 60_000)))
        });
        #[cfg(all(feature = "resilience", feature = "toml-config"))]
        if let Some(ref gate) = live_gate {
            crate::app_reload::bind_live_config(
                gate,
                admission.clone(),
                toml_limiter_slot.clone(),
                live_trusted_proxies.clone(),
                self.logger.clone(),
            );
        }
        #[cfg(all(feature = "resilience", feature = "toml-config"))]
        let unshared_factory: Arc<dyn Fn() -> Pipeline + Send + Sync> = match (&live_gate, &operational) {
            (Some(gate), _) => {
                let gate = Arc::clone(gate);
                let limiter_slot = toml_limiter_slot.clone();
                Arc::new(move || {
                    let mut p = base_factory()
                        .with_allowed_origins(gate.config().cors_origins().to_vec())
                        .with_flag_gate_guard(Arc::clone(&gate));
                    if let Some(ref slot) = limiter_slot {
                        p = p.with_shared_pre_rate_limit(crate::shared::Shared::Shared(Arc::clone(slot)));
                    }
                    p
                })
            }
            (None, Some(config)) => {
                let origins = config.cors_origins().to_vec();
                let limiter_slot = toml_limiter_slot.clone().map_or_else(
                    || Arc::new(std::sync::Mutex::new(RateLimiter::new(config.rate_limit_per_minute(), 60_000))),
                    |slot| Arc::clone(&slot),
                );
                Arc::new(move || {
                    base_factory()
                        .with_shared_pre_rate_limit(crate::shared::Shared::Shared(Arc::clone(&limiter_slot)))
                        .with_allowed_origins(origins.clone())
                })
            }
            (None, None) => base_factory,
        };
        #[cfg(not(all(feature = "resilience", feature = "toml-config")))]
        let unshared_factory = base_factory;
        let mut shared_guards = self.shared_guards.clone();
        #[cfg(all(feature = "resilience", feature = "toml-config"))]
        if let Some(slot) = &toml_limiter_slot {
            shared_guards.fill_pre_rate_missing(Arc::clone(slot));
        }
        (unshared_factory, admission, trusted_proxies, live_trusted_proxies, shared_guards)
    }
}

pub use crate::app::App;
use crate::builder_transports::missing;


/// Type alias for a boxed invoker future used by custom work loops.
pub type BoxedInvocation<'a> = BoxFuture<'a, Result<OperationOutput, DomainError>>;

#[cfg(test)]
#[path = "builder_tests.rs"]
mod tests;
