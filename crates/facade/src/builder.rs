//! Composition root with explicit start modes and injectable wiring.
//!
//! The builder is the only place where transports, policies and the operation
//! port are assembled. Every dependency is explicit and feature-gated, so a
//! consumer never pays for a transport it did not select.

use std::net::SocketAddr;
use std::sync::Arc;

use orion_contracts::{
    BoxFuture, CancellationToken, CallContext, CorrelationId, DomainError, ErrorKind, OperationCall,
    OperationInvoker, OperationOutput, ProjectionRole, ReadConsistency, TenantScope, Uuid,
};
use crate::route_policies::HttpsPolicy;
use crate::server_config::{BindAddress, StartMode};
#[cfg(all(feature = "resilience", feature = "toml-config"))]
use crate::config_reload::OperationalConfig;
#[cfg(all(feature = "resilience", feature = "toml-config"))]
use orion_resilience::RateLimiter;

use crate::http_server::serve_http_with_drain_ms;
use crate::mux::ProtocolMux;
use crate::pipeline::{Pipeline, PipelineRequest};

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
    mode: StartMode,
    bind: Option<BindAddress>,
    admin_bind: Option<SocketAddr>,
    admission: Option<crate::admission::ConnectionAdmission>,
    #[cfg(feature = "auth")]
    auth: Option<Arc<orion_auth::AuthRouter>>,
    #[cfg(feature = "wss")]
    wss: Option<Arc<crate::wss_gateway::WssGateway>>,
    #[cfg(all(feature = "resilience", feature = "toml-config"))]
    operational: Option<OperationalConfig>,
    https_policy: HttpsPolicy,
    metrics: Option<Arc<crate::admission::ProviderVitals>>,
    mux: ProtocolMux, pub(crate) extra_http: Vec<Box<dyn crate::mux::HttpProtocolAdapter>>,
    invoker: Option<Arc<dyn OperationInvoker>>,
    factory: Arc<dyn Fn() -> Pipeline + Send + Sync>,
    shared_guards: crate::shared::SharedGuards,
    cancellation: CancellationToken,
    pub(crate) shutdown_drain_ms: u64,
    pub(crate) transport_family: Option<crate::transport_profile::TransportFamily>,
    hooks: Option<Arc<orion_runtime::HookRegistry>>,
    uds_peer_policy: Option<crate::peer_auth::UdsPeerPolicy>,
    #[cfg(all(feature = "resilience", feature = "toml-config"))]
    pub(crate) reload: Option<crate::app_reload::ReloadConfig>,
}
impl Default for AppBuilder {
    fn default() -> Self {
        Self {
            mode: StartMode::Serve,
            bind: None,
            admin_bind: None,
            admission: None,
            #[cfg(feature = "auth")]
            auth: None,
            #[cfg(feature = "wss")]
            wss: None,
            #[cfg(all(feature = "resilience", feature = "toml-config"))]
            operational: None,
            https_policy: HttpsPolicy::Optional,
            metrics: None,
            mux: ProtocolMux::new(), extra_http: Vec::new(),
            invoker: None,
            factory: Arc::new(Pipeline::new),
            shared_guards: crate::shared::SharedGuards::new(),
            cancellation: CancellationToken::new(),
            shutdown_drain_ms: crate::server_config::ServerTimeouts::default().shutdown_drain_ms,
            transport_family: None,
            hooks: None,
            uds_peer_policy: None,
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

    /// Registers a provider health source exposed as `/_metrics`.
    #[must_use]
    pub fn with_metrics(mut self, metrics: Arc<crate::admission::ProviderVitals>) -> Self {
        self.metrics = Some(metrics);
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
        let unshared_factory: Arc<dyn Fn() -> Pipeline + Send + Sync> = match operational {
            Some(config) => {
                let origins = config.cors_origins().to_vec();
                let rate = config.rate_limit_per_minute();
                Arc::new(move || {
                    base_factory()
                        .with_pre_rate_limit(RateLimiter::new(rate, 60_000))
                        .with_allowed_origins(origins.clone())
                })
            }
            None => base_factory,
        };
        #[cfg(not(all(feature = "resilience", feature = "toml-config")))]
        let unshared_factory = base_factory;
        let shared = Arc::new(self.shared_guards);
        let factory: Arc<dyn Fn() -> Pipeline + Send + Sync> =
            Arc::new(move || unshared_factory().with_shared_bundle(&shared));
        let factory = crate::transport_quotas::apply_family(factory, self.transport_family);
        let mut mux = self.mux;
        crate::http_adapters::register_extra(&mut mux, self.extra_http);
        Ok(App {
            mode: self.mode,
            bind: self.bind,
            admin_bind: self.admin_bind,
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

impl std::fmt::Debug for App {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut debug = f.debug_struct("App");
        debug.field("mode", &self.mode);
        #[cfg(feature = "auth")]
        debug.field("auth", &self.auth.is_some());
        #[cfg(feature = "wss")]
        debug.field("wss", &self.wss.is_some());
        debug
            .field("bind", &self.bind)
            .field("invoker", &self.invoker.is_some())
            .finish_non_exhaustive()
    }
}

/// Runnable application assembled by [`AppBuilder`].
pub struct App {
    mode: StartMode,
    bind: Option<BindAddress>,
    admin_bind: Option<SocketAddr>,
    admission: Option<crate::admission::ConnectionAdmission>,
    #[cfg(feature = "auth")]
    auth: Option<Arc<orion_auth::AuthRouter>>,
    #[cfg(feature = "wss")]
    wss: Option<Arc<crate::wss_gateway::WssGateway>>,
    https_policy: HttpsPolicy,
    metrics: Option<Arc<crate::admission::ProviderVitals>>,
    mux: Arc<ProtocolMux>,
    invoker: Option<Arc<dyn OperationInvoker>>,
    factory: Arc<dyn Fn() -> Pipeline + Send + Sync>,
    cancellation: CancellationToken,
    shutdown_drain_ms: u64,
    hooks: Option<Arc<orion_runtime::HookRegistry>>,
    uds_peer_policy: Option<crate::peer_auth::UdsPeerPolicy>,
    #[cfg(all(feature = "resilience", feature = "toml-config"))]
    pub(crate) reload: Option<crate::app_reload::ReloadConfig>,
    /// Trusted proxy CIDRs allowed to set `X-Forwarded-For` (from operational config).
    trusted_proxies: Vec<String>,
}

impl App {
    /// Returns the selected start mode.
    pub const fn mode(&self) -> StartMode {
        self.mode
    }

    /// Returns a handle to the shared cancellation token.
    pub fn cancellation(&self) -> CancellationToken {
        self.cancellation.clone()
    }

    /// Returns the selected listener address.
    pub const fn bind(&self) -> Option<&BindAddress> {
        self.bind.as_ref()
    }

    /// Runs the selected start mode until cancellation.
    ///
    /// # Errors
    /// Returns [`DomainError`] when the listener or worker fails.
    pub async fn run(&self) -> Result<(), DomainError> {
        if let Some(hooks) = &self.hooks {
            hooks.startup();
        }
        #[cfg(all(feature = "resilience", feature = "toml-config"))]
        let reload_task = crate::app_reload::spawn(self.reload.as_ref(), &self.cancellation)
            .unwrap_or_default();
        #[cfg(not(all(feature = "resilience", feature = "toml-config")))]
        let reload_task: crate::app_reload::ReloadTask = Vec::new();
        crate::app_signal::spawn_shutdown(self.cancellation.clone());
        let result = match self.mode {
            StartMode::Embedded => Ok(()),
            StartMode::WorkOnly => self.run_work().await,
            StartMode::Serve => self.run_serve().await,
            StartMode::ServeAndWork | StartMode::All => {
                tokio::select! {
                    result = self.run_serve() => result,
                    result = self.run_work() => result,
                }
            }
        };
        #[cfg(all(feature = "resilience", feature = "toml-config"))]
        crate::app_reload::abort(reload_task);
        #[cfg(not(all(feature = "resilience", feature = "toml-config")))]
        let _ = reload_task;
        if let Some(hooks) = &self.hooks {
            hooks.shutdown();
        }
        result
    }

    async fn run_serve(&self) -> Result<(), DomainError> {
        let Some(bind) = self.bind.as_ref() else {
            return Err(missing("listener address"));
        };
        match bind {
            BindAddress::Tcp(addr) => {
                let http = serve_http_with_drain_ms(
                    *addr,
                    Arc::clone(&self.mux),
                    Arc::clone(self.invoker.as_ref().ok_or_else(|| missing("operation invoker"))?),
                    Arc::clone(&self.factory),
                    self.admission.clone(),
                    crate::route_policies::RoutePolicies {
                        #[cfg(feature = "auth")]
                        auth: self.auth.clone(),
                        #[cfg(feature = "wss")]
                        wss: self.wss.clone(),
                        https_policy: self.https_policy,
                        #[cfg(all(feature = "resilience", feature = "toml-config"))]
                        trusted_proxies: self.trusted_proxies.clone(),
                        #[cfg(not(all(feature = "resilience", feature = "toml-config")))]
                        trusted_proxies: Vec::new(),
                        ..crate::route_policies::RoutePolicies::default()
                    },
                    self.cancellation.clone(),
                    self.hooks.clone(),
                    self.shutdown_drain_ms,
                );
                match self.admin_bind {
                    Some(admin) => {
                        tokio::select! {
                            result = http => result,
                            result = crate::http_server::serve_admin(
                                admin,
                                self.cancellation.clone(),
                                self.metrics.clone(),
                            ) => result,
                        }
                    }
                    None => http.await,
                }
            }
            BindAddress::Udp(_) => Err(unsupported("udp listener")),
            #[cfg(all(feature = "uds", unix))]
            BindAddress::Unix(path) => {
                crate::uds_server::serve_http_unix_with_drain_ms(
                    path.clone(),
                    Arc::clone(&self.mux),
                    Arc::clone(self.invoker.as_ref().ok_or_else(|| missing("operation invoker"))?),
                    Arc::clone(&self.factory),
                    self.admission.clone(),
                    crate::route_policies::RoutePolicies {
                        #[cfg(feature = "auth")]
                        auth: self.auth.clone(),
                        #[cfg(feature = "wss")]
                        wss: self.wss.clone(),
                        https_policy: self.https_policy,
                        // UDS peers use credentials; XFF is never trusted here.
                        ..crate::route_policies::RoutePolicies::default()
                    },
                    self.cancellation.clone(),
                    self.uds_peer_policy.clone(),
                    self.hooks.clone(),
                    self.shutdown_drain_ms,
                )
                .await
            }
            #[cfg(all(unix, not(feature = "uds")))]
            BindAddress::Unix(_) => Err(unsupported("uds feature disabled")),
        }
    }

    async fn run_work(&self) -> Result<(), DomainError> {
        let invoker = Arc::clone(self.invoker.as_ref().ok_or_else(|| missing("operation invoker"))?);
        let cancellation = self.cancellation.clone();
        while !cancellation.is_cancelled() {
            let ctx = CallContext::new(
                TenantScope::Global,
                CorrelationId::new(Uuid::from_bytes([0; 16])),
                cancellation.clone(),
                ReadConsistency::Primary,
                ProjectionRole::Public,
            );
            let call = OperationCall {
                operation: String::from("work.tick"),
                payload: Vec::new(),
                metadata: std::collections::BTreeMap::new(),
            };
            let headers = std::collections::BTreeMap::new();
            let request = PipelineRequest::new(&ctx, &call, invoker.as_ref(), &headers, "WORK", "/work");
            let _ = (self.factory)().invoke(request).await?;
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        Ok(())
    }
}

fn missing(what: &'static str) -> DomainError {
    DomainError::new(
        ErrorKind::InvalidInput,
        "APP_MISSING_DEPENDENCY",
        what,
    )
}

fn unsupported(what: &'static str) -> DomainError {
    DomainError::new(
        ErrorKind::Unavailable,
        "APP_UNSUPPORTED_BIND",
        what,
    )
}

/// Type alias for a boxed invoker future used by custom work loops.
pub type BoxedInvocation<'a> = BoxFuture<'a, Result<OperationOutput, DomainError>>;
