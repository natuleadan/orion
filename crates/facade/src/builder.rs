//! Composition root with explicit start modes and injectable wiring.
//!
//! The builder is the only place where transports, policies and the operation
//! port are assembled. Every dependency is explicit and feature-gated, so a
//! consumer never pays for a transport it did not select.

use std::net::SocketAddr;
use std::sync::Arc;

use orion_contracts::{
    BoxFuture, CancellationToken, DomainError, ErrorKind, OperationInvoker, OperationOutput,
};
#[cfg(feature = "resilience")]
use orion_contracts::{AccessLogMode, LogSink};
use crate::route_policies::HttpsPolicy;
use crate::server_config::{BindAddress, StartMode};
#[cfg(all(feature = "resilience", feature = "toml-config"))]
use crate::config_reload::OperationalConfig;
#[cfg(all(feature = "resilience", feature = "toml-config"))]
use orion_resilience::RateLimiter;

use crate::mux::ProtocolMux;
use crate::pipeline::Pipeline;

impl std::fmt::Debug for AppBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppBuilder")
            .field("mode", &self.mode)
            .field("bind", &self.bind)
            .field("invoker", &self.invoker.is_some())
            .finish_non_exhaustive()
    }
}

/// Explicit composition root for an Orion application.
pub struct AppBuilder {
    mode: StartMode, bind: Option<BindAddress>,
    admin_bind: Option<SocketAddr>,
    probe_config: Option<crate::mux::ProbeConfig>, admission: Option<crate::admission::ConnectionAdmission>,
    #[cfg(feature = "auth")]
    auth: Option<Arc<orion_auth::AuthRouter>>,
    #[cfg(feature = "wss")]
    wss: Option<Arc<crate::wss_gateway::WssGateway>>,
    #[cfg(all(feature = "resilience", feature = "toml-config"))]
    operational: Option<OperationalConfig>,
    https_policy: HttpsPolicy,
    metrics: Option<Arc<crate::admission::ProviderVitals>>,
    #[cfg(feature = "resilience")]
    access_log: Option<crate::access_log::AccessLogRuntime>,
    #[cfg(feature = "resilience")]
    pub(crate) span_exporter: Option<crate::server_span::SpanRuntime>,
    pub(crate) metrics_registry: Option<Arc<orion_contracts::metrics_registry::InstrumentCatalog>>, pub(crate) route_status_metrics: bool, pub(crate) slo_window: Option<(u64, u32)>,
    mux: ProtocolMux, pub(crate) extra_http: Vec<Box<dyn crate::mux::HttpProtocolAdapter>>,
    invoker: Option<Arc<dyn OperationInvoker>>, factory: Arc<dyn Fn() -> Pipeline + Send + Sync>,
    shared_guards: crate::shared::SharedGuards,
    cancellation: CancellationToken, pub(crate) shutdown_drain_ms: u64,
    pub(crate) transport_family: Option<crate::transport_profile::TransportFamily>,
    hooks: Option<Arc<orion_runtime::HookRegistry>>, request_scope: Option<Arc<crate::scoped_providers::ScopedProviderRegistry>>, response_compression: bool,
    uds_peer_policy: Option<crate::peer_auth::UdsPeerPolicy>,
    #[cfg(all(feature = "resilience", feature = "toml-config"))]
    pub(crate) reload: Option<crate::app_reload::ReloadConfig>,
}
impl Default for AppBuilder {
    fn default() -> Self {
        Self {
            mode: StartMode::Serve, bind: None,
            admin_bind: None, probe_config: None,
            admission: None,
            #[cfg(feature = "auth")]
            auth: None,
            #[cfg(feature = "wss")]
            wss: None,
            #[cfg(all(feature = "resilience", feature = "toml-config"))]
            operational: None,
            https_policy: HttpsPolicy::Optional,
            metrics: None,
            #[cfg(feature = "resilience")]
            access_log: None,
            #[cfg(feature = "resilience")]
            span_exporter: None,
            metrics_registry: None, route_status_metrics: false, slo_window: None,
            mux: ProtocolMux::new(), extra_http: Vec::new(),
            invoker: None, factory: Arc::new(Pipeline::new),
            shared_guards: crate::shared::SharedGuards::new(),
            cancellation: CancellationToken::new(), shutdown_drain_ms: crate::server_config::ServerTimeouts::default().shutdown_drain_ms,
            transport_family: None, hooks: None, uds_peer_policy: None, request_scope: None, response_compression: false,
            #[cfg(all(feature = "resilience", feature = "toml-config"))]
            reload: None,
        }
    }
}
impl AppBuilder {
    /// Creates an empty builder.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
    /// Selects the start mode.
    #[must_use]
    pub const fn with_mode(mut self, mode: StartMode) -> Self {
        self.mode = mode;
        self
    }
    /// Selects the listener address.
    #[must_use]
    pub fn with_bind(mut self, bind: BindAddress) -> Self {
        self.bind = Some(bind);
        self
    }
    /// Adds a dedicated administrative probe listener.
    #[must_use]
    pub const fn with_admin_bind(mut self, addr: SocketAddr) -> Self {
        self.admin_bind = Some(addr);
        self
    }
    /// Sets the probe configuration used by the admin listener,
    /// including injected `/_version` metadata.
    #[must_use]
    pub fn with_probe_config(mut self, config: crate::mux::ProbeConfig) -> Self {
        self.probe_config = Some(config);
        self
    }

    /// Installs orthogonal socket and in-flight request limits.
    #[must_use]
    pub fn with_admission(mut self, admission: crate::admission::ConnectionAdmission) -> Self {
        self.admission = Some(admission);
        self
    }

    /// Registers the auth router enforced before format dispatch.
    #[cfg(feature = "auth")]
    #[must_use]
    pub fn with_auth_router(mut self, auth: Arc<orion_auth::AuthRouter>) -> Self {
        self.auth = Some(auth);
        self
    }

    /// Registers the WSS upgrade gateway enforced before format dispatch.
    #[cfg(feature = "wss")]
    #[must_use]
    pub fn with_wss_gateway(mut self, gateway: Arc<crate::wss_gateway::WssGateway>) -> Self {
        self.wss = Some(gateway);
        self
    }

    /// Redirects plain HTTP to HTTPS with `308`.
    #[must_use]
    pub const fn with_https_redirect(mut self) -> Self {
        self.https_policy = HttpsPolicy::Required;
        self
    }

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

    /// Registers a provider health source exposed as `/_metrics`.
    #[must_use]
    pub fn with_metrics(mut self, metrics: Arc<crate::admission::ProviderVitals>) -> Self {
        self.metrics = Some(metrics);
        self
    }

    /// Emits an access-log line for every dispatched response.
    #[cfg(feature = "resilience")]
    #[must_use]
    pub fn with_access_log(
        mut self,
        sink: Arc<dyn LogSink>,
        mode: AccessLogMode,
    ) -> Self {
        self.access_log = Some(crate::access_log::AccessLogRuntime::new(sink, mode, 1_000));
        self
    }

    /// Emits access-log lines for a deterministic `sample_permille`
    /// share of eligible responses (values above 1000 behave as 1000).
    #[cfg(feature = "resilience")]
    #[must_use]
    pub fn with_access_log_sampled(
        mut self,
        sink: Arc<dyn LogSink>,
        mode: AccessLogMode,
        sample_permille: u32,
    ) -> Self {
        self.access_log =
            Some(crate::access_log::AccessLogRuntime::new(sink, mode, sample_permille));
        self
    }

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

    /// Shares one policy-guard set across every pipeline the factory builds.
    ///
    /// The bundle is installed per listener: all connections served from this
    /// composition observe the same rate-limit, breaker, idempotency and
    /// brute-force state instead of resetting it on every request.
    #[must_use]
    pub fn with_shared_guards(mut self, guards: crate::shared::SharedGuards) -> Self {
        self.shared_guards = guards;
        self
    }

    /// Attaches request-scoped providers to every pipeline the factory builds.
    #[must_use]
    pub fn with_request_scope(mut self, registry: Arc<crate::scoped_providers::ScopedProviderRegistry>) -> Self { self.request_scope = Some(registry); self }

    /// Enables gzip response compression when clients accept it.
    #[must_use]
    pub fn with_response_compression(mut self) -> Self { self.response_compression = true; self }

    /// Shares a cancellation token with the composed application.
    #[must_use]
    pub fn with_cancellation(mut self, cancellation: CancellationToken) -> Self {
        self.cancellation = cancellation;
        self
    }

    /// Sets the Unix socket peer allowlist used by `BindAddress::Unix`.
    #[must_use]
    pub fn with_uds_peer_policy(mut self, policy: crate::peer_auth::UdsPeerPolicy) -> Self {
        self.uds_peer_policy = Some(policy);
        self
    }

    /// Registers the lifecycle hook registry emitted on startup and shutdown.
    #[must_use]
    pub fn with_hooks(mut self, hooks: Arc<orion_runtime::HookRegistry>) -> Self {
        self.hooks = Some(hooks);
        self
    }

    /// Validates the composition and produces a runnable [`App`].
    ///
    /// # Errors
    /// Returns [`DomainError`] when the listener or invoker is missing.
    pub fn build(self) -> Result<App, DomainError> {
        if self.mode.serves() && self.bind.is_none() {
            return Err(missing("listener address"));
        }
        if self.mode != StartMode::Embedded && self.invoker.is_none() {
            return Err(missing("operation invoker"));
        }
        #[cfg(all(feature = "resilience", feature = "toml-config"))]
        let operational = self.operational;
        #[cfg(all(feature = "resilience", feature = "toml-config"))]
        let trusted_proxies = operational
            .as_ref()
            .map(|config| config.trusted_proxies().to_vec())
            .unwrap_or_default();
        #[cfg(all(feature = "resilience", feature = "toml-config"))]
        let admission = self.admission.or_else(|| {
            operational.as_ref().map(|config| {
                crate::admission::ConnectionAdmission::new(
                    config.max_connections(),
                    config.max_concurrent_requests(),
                )
            })
        });
        #[cfg(not(all(feature = "resilience", feature = "toml-config")))]
        let admission = self.admission;
        let base_factory = self.factory;
        #[cfg(all(feature = "resilience", feature = "toml-config"))]
        let toml_limiter_slot = operational.as_ref().map(|config| {
            Arc::new(std::sync::Mutex::new(RateLimiter::new(config.rate_limit_per_minute(), 60_000)))
        });
        #[cfg(all(feature = "resilience", feature = "toml-config"))]
        let unshared_factory: Arc<dyn Fn() -> Pipeline + Send + Sync> = match operational {
            Some(config) => {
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
            None => base_factory,
        };
        #[cfg(not(all(feature = "resilience", feature = "toml-config")))]
        let unshared_factory = base_factory;
        let mut shared_guards = self.shared_guards;
        #[cfg(all(feature = "resilience", feature = "toml-config"))]
        if let Some(slot) = &toml_limiter_slot {
            shared_guards.fill_pre_rate_missing(Arc::clone(slot));
        }
        if let Some(family) = self.transport_family {
            let profile = crate::transport_profile::TransportProfile::for_family(family);
            shared_guards.fill_missing(profile.shared_guards());
        }
        let shared = Arc::new(shared_guards);
        let family_factory = crate::transport_quotas::apply_family(unshared_factory, self.transport_family);
        let request_scope = self.request_scope.clone();
        let factory: Arc<dyn Fn() -> Pipeline + Send + Sync> =
            Arc::new(move || family_factory().with_shared_bundle(&shared).with_request_scope_opt(request_scope.clone()));
        let mut mux = self.mux;
        crate::http_adapters::register_extra(&mut mux, self.extra_http);
        Ok(App {
            mode: self.mode,
            bind: self.bind,
            admin_bind: self.admin_bind,
            probe_config: self.probe_config,
            admission,
            #[cfg(feature = "auth")]
            auth: self.auth,
            #[cfg(feature = "wss")]
            wss: self.wss,
            metrics: self.metrics,
            mux: Arc::new(mux),
            invoker: self.invoker,
            factory,
            https_policy: self.https_policy,
            access_log: self.access_log.clone(),
            span_exporter: self.span_exporter.clone(),
            metrics_registry: self.metrics_registry.clone(), route_status_metrics: self.route_status_metrics, response_compression: self.response_compression, slo_window: self.slo_window,
            cancellation: self.cancellation,
            shutdown_drain_ms: self.shutdown_drain_ms,
            hooks: self.hooks,
            uds_peer_policy: self.uds_peer_policy,
            #[cfg(all(feature = "resilience", feature = "toml-config"))]
            reload: self.reload,
            #[cfg(all(feature = "resilience", feature = "toml-config"))]
            trusted_proxies,
            #[cfg(not(all(feature = "resilience", feature = "toml-config")))]
            trusted_proxies: Vec::new(),
        })
    }
}

pub use crate::app::App;

pub(crate) fn missing(what: &'static str) -> DomainError {
    DomainError::new(
        ErrorKind::InvalidInput,
        "APP_MISSING_DEPENDENCY",
        what,
    )
}

pub(crate) fn unsupported(what: &'static str) -> DomainError {
    DomainError::new(
        ErrorKind::Unavailable,
        "APP_UNSUPPORTED_BIND",
        what,
    )
}

/// Type alias for a boxed invoker future used by custom work loops.
pub type BoxedInvocation<'a> = BoxFuture<'a, Result<OperationOutput, DomainError>>;

#[cfg(test)]
mod tests {
    use super::AppBuilder;
    use orion_contracts::{
        AccessLogMode, BoxFuture, CallContext, CancellationToken, CorrelationId, DomainError,
        LogSink, OperationCall, OperationInvoker, OperationOutput, ProjectionRole,
        ReadConsistency, TenantScope, Uuid,
    };
    use std::collections::BTreeMap;
    use std::sync::Arc;

    #[derive(Debug)]
    struct Echo;

    impl OperationInvoker for Echo {
        fn invoke<'a>(
            &'a self,
            _ctx: &'a CallContext,
            call: OperationCall,
        ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
            Box::pin(async move {
                Ok(OperationOutput { status: 200, payload: call.payload, metadata: BTreeMap::new() })
            })
        }
    }

    #[derive(Debug, Default)]
    struct VecSink;

    impl LogSink for VecSink {
        fn emit(&self, _line: &str) {}
    }

    #[test]
    fn builder_propagates_access_log_into_app() {
        let sink: Arc<dyn LogSink> = Arc::new(VecSink);
        let addr: std::net::SocketAddr = "127.0.0.1:0".parse().expect("loopback addr");
        let app = AppBuilder::default()
            .with_bind(crate::server_config::BindAddress::Tcp(addr))
            .with_invoker(Arc::new(Echo))
            .with_access_log_sampled(sink, AccessLogMode::All, 500)
            .build()
            .expect("build app with access log");
        assert!(app.access_log.is_some(), "builder access log reaches the built app");

        let bare = AppBuilder::default()
            .with_bind(crate::server_config::BindAddress::Tcp(addr))
            .with_invoker(Arc::new(Echo))
            .build()
            .expect("build app without access log");
        assert!(bare.access_log.is_none(), "access log stays off unless configured");
    }

    #[test]
    fn shared_pre_rate_limit_survives_transport_family() {
        let addr: std::net::SocketAddr = "127.0.0.1:0".parse().expect("loopback addr");
        let app = AppBuilder::default()
            .with_bind(crate::server_config::BindAddress::Tcp(addr))
            .with_invoker(Arc::new(Echo))
            .with_transport_family(crate::transport_profile::TransportFamily::Rest)
            .with_shared_guards(
                crate::shared::SharedGuards::new()
                    .with_pre_rate_limiter(orion_resilience::RateLimiter::new(1, 60_000)),
            )
            .build()
            .expect("build app with shared guards and family");
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime")
            .block_on(async {
                let ctx = CallContext::new(
                    TenantScope::Global,
                    CorrelationId::new(Uuid::from_bytes([7; 16])),
                    CancellationToken::new(),
                    ReadConsistency::Primary,
                    ProjectionRole::Authenticated,
                );
                let call = OperationCall {
                    operation: "GET /x".to_owned(),
                    payload: Vec::new(),
                    metadata: BTreeMap::new(),
                };
                let empty = BTreeMap::new();
                let mut first = (app.factory)();
                let first_out = first
                    .invoke(crate::PipelineRequest::new(&ctx, &call, &Echo, &empty, "GET", "/x"))
                    .await
                    .expect("first request passes the shared limiter");
                assert_eq!(first_out.status, 200, "first request served");
                let mut second = (app.factory)();
                let limited = second
                    .invoke(crate::PipelineRequest::new(&ctx, &call, &Echo, &empty, "GET", "/x"))
                    .await
                    .expect("second request is a terminal 429 output");
                assert_eq!(limited.status, 429, "shared limiter survives the family profile");
                assert_eq!(
                    limited.metadata.get("Retry-After").map(String::as_str),
                    Some("60"),
                    "exact retry-after from the shared limiter window"
                );
            });
    }
}
