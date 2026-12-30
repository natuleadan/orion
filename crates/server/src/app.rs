//! Runnable application assembled by [`crate::AppBuilder`](crate::builder::AppBuilder).

use std::net::SocketAddr;
use std::sync::Arc;

use orion_contracts::{
    CallContext, CancellationToken, CorrelationId, DomainError, OperationCall, OperationInvoker,
    ProjectionRole, ReadConsistency, TenantScope, Uuid,
};

use crate::builder_transports::missing;
#[cfg(any(not(feature = "http3"), all(unix, not(feature = "uds"))))]
use crate::builder_transports::unsupported;
use crate::http_server::serve_http_with_drain_ms;
use orion_mux::mux::ProtocolMux;
use crate::pipeline::{Pipeline, PipelineRequest};
use crate::route_policies::HttpsPolicy;
use crate::server_config::{BindAddress, StartMode};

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

/// Runnable application assembled by [`crate::AppBuilder`].
pub struct App {
    pub(crate) mode: StartMode, pub(crate) started_at: std::time::Instant,
    pub(crate) bind: Option<BindAddress>,
    pub(crate) admin_bind: Option<SocketAddr>, pub(crate) admin_max_connections: usize, pub(crate) admin_max_body_bytes: usize, pub(crate) profile_cooldown_secs: u64, pub(crate) profiler: Option<Arc<dyn crate::profiling::ProfileCapturePort>>, pub(crate) span_flush_interval_ms: u64, pub(crate) admin_authorizer: Option<Arc<dyn crate::admin_auth::AdminAuthorizer>>,
    pub(crate) probe_config: Option<orion_mux::mux::ProbeConfig>,
    pub(crate) admission: Option<crate::admission::ConnectionAdmission>,
    #[cfg(feature = "auth")]
    pub(crate) auth: Option<Arc<orion_auth::AuthRouter>>,
    #[cfg(feature = "auth")]
    pub(crate) basic_realm: Option<String>, pub(crate) response_encoders: crate::route_policies::CodingEncoders, pub(crate) request_decoders: Vec<(String, crate::http_gunzip::RequestDecoderFn)>, pub(crate) auth_challenge_extras: crate::route_policies::ChallengeExtrasOwned, pub(crate) early_hints: Vec<String>, pub(crate) auth_challenge_mode: crate::route_policies::AuthChallengeMode, pub(crate) request_id_mode: crate::route_policies::RequestIdMode, pub(crate) response_time_header_mode: orion_contracts::ResponseTimeHeaderMode,
    pub(crate) gzip_threshold_bytes: Option<usize>,
    #[cfg(feature = "wss")]
    pub(crate) wss: Option<Arc<crate::wss_gateway::WssGateway>>,
    pub(crate) https_policy: HttpsPolicy,
    pub(crate) metrics: Option<Arc<crate::admission::ProviderVitals>>,
    #[cfg(feature = "rest-formats")] pub(crate) formats_policy: crate::formats_policy::FormatsPolicy, #[cfg(feature = "rest")] pub(crate) redirects: orion_transport_rest::redirect::RedirectTable, #[cfg(feature = "rest")] pub(crate) rewrites: orion_transport_rest::rewrite::RewriteTable, pub(crate) security_headers: Option<orion_security::SecurityHeadersPolicy>, #[cfg(feature = "rest")] pub(crate) ip_filter: Option<crate::ip_filter::SharedIpFilterPolicy>, pub(crate) state_bag: Option<Arc<crate::state::AppState>>, pub(crate) services: Option<Arc<orion_runtime::ComponentRegistry>>, pub(crate) service_container: Option<Arc<std::sync::Mutex<orion_runtime::ProviderCatalog>>>, pub(crate) shared_state_store: Option<crate::state::NamespacedStateStore>, pub(crate) proxy_header: Option<String>, pub(crate) proxy_trust: crate::proxy_trust::ProxyTrustConfig, pub(crate) json_codec: Option<crate::state::JsonCodecHandle>, pub(crate) service_lifecycle: tokio::sync::Mutex<()>,
    pub(crate) access_log: Option<crate::access_log::AccessLogRuntime>,
    pub(crate) span_exporter: Option<crate::server_span::SpanRuntime>, pub(crate) stats_reporter: Option<std::sync::Arc<crate::stats_reporter::StatsReporter>>, pub(crate) writer: crate::route_policies::WriterPolicy, pub(crate) get_only: bool, pub(crate) max_ranges: usize, #[cfg_attr(not(unix), expect(dead_code, reason = "only unix socket serving reads this"))] pub(crate) unix_socket_mode: Option<u32>, pub(crate) default_layout: Option<String>,
    pub(crate) logger: Option<crate::app_logger::AppLogger>,
    pub(crate) health_probes: crate::health_probes::RegisteredHealthProbes,
    pub(crate) metrics_registry: Option<Arc<orion_contracts::metrics_registry::InstrumentCatalog>>,
    pub(crate) metrics_opt_ins: crate::route_policies::MetricsOptIns, pub(crate) response_compression: bool, pub(crate) compression_level: orion_codec::CompressionLevel, pub(crate) accept_control: Option<std::sync::Arc<crate::tcp_accept::AcceptControl>>, pub(crate) tcp_accept_options: crate::tcp_accept::TcpAcceptOptions,
    pub(crate) slo_window: Option<(u64, u32)>,
    pub(crate) mux: Arc<ProtocolMux>,
    pub(crate) invoker: Option<Arc<dyn OperationInvoker>>,
    pub(crate) streaming_invoker: Option<crate::route_policies::StreamingInvokerSlot>,
    pub(crate) factory: Arc<dyn Fn() -> Pipeline + Send + Sync>,
    pub(crate) cancellation: CancellationToken,
    pub(crate) shutdown_drain_ms: u64, pub(crate) health_probe_timeout_ms: u64,
    pub(crate) timeouts: crate::server_config::ServerTimeouts,
    pub(crate) http_limits: crate::server_config::HttpLimits,
    pub(crate) dispatch_profile: crate::server_config::DispatchProfile,
    pub(crate) header_case: crate::server_config::HeaderCasePolicy,
    pub(crate) connection_lifetime: crate::server_config::ConnectionLifetime, pub(crate) call_metadata_mode: crate::metadata_mode::CallMetadataMode, pub(crate) closing_behavior: crate::server_config::ClosingBehavior,
    pub(crate) timeout_exempt_paths: Vec<String>, pub(crate) reuse_port: bool,
    pub(crate) h2_settings: crate::h2_settings::H2Settings,
    #[cfg(feature = "http3")]
    pub(crate) h3_tls: Option<(Vec<u8>, Vec<u8>)>,
    #[cfg(all(feature = "rest", feature = "tls"))]
    pub(crate) tls: Option<orion_transport_rest::ReloadableTlsAcceptor>,
    #[cfg(feature = "rest-formats")]
    pub(crate) sse_hub: Option<Arc<crate::sse_hub::SseHub>>,
    pub(crate) hooks: Option<Arc<orion_runtime::HookRegistry>>,
    #[cfg_attr(not(unix), expect(dead_code, reason = "only unix peer auth reads this"))] pub(crate) uds_peer_policy: Option<orion_mux::peer_auth::UdsPeerPolicy>,
    #[cfg(all(feature = "resilience", feature = "toml-config"))]
    pub(crate) reload: Option<crate::app_reload::ReloadConfig>,
    /// Trusted proxy CIDRs allowed to set `X-Forwarded-For` (from operational config).
    pub(crate) trusted_proxies: Vec<String>,
    pub(crate) live_trusted_proxies: Option<crate::proxy_trust::LiveTrustedProxies>,
    pub(crate) kube_probes: Option<Arc<crate::probe_state::KubeProbeState>>,
    pub(crate) load_shedder: Option<Arc<crate::load_shedder::PressureShedderGate>>,
    #[cfg(feature = "rest")]
    pub(crate) not_found_handler: Option<crate::route_policies::HandlerSlot<crate::route_policies::NotFoundHandlerFn>>,
    #[cfg(feature = "rest")]
    pub(crate) method_not_allowed_handler: Option<crate::route_policies::HandlerSlot<crate::route_policies::MethodNotAllowedHandlerFn>>,
    #[cfg(all(feature = "resilience", feature = "toml-config"))]
    pub(crate) operational_config: Option<crate::config_reload::OperationalConfig>,
    #[cfg(all(feature = "resilience", feature = "toml-config"))]
    pub(crate) config_handle: Option<(Arc<orion_runtime::LiveConfig<crate::config_reload::OperationalConfig>>, Arc<crate::config_reload::FlagGateGuard>)>, #[cfg(all(feature = "resilience", feature = "toml-config"))] pub(crate) live_gate: Option<Arc<crate::config_reload::FlagGateGuard>>,
}

impl App {
    /// Returns the selected start mode.
    pub const fn mode(&self) -> StartMode { self.mode }

    /// Returns a handle to the shared cancellation token.
    pub fn cancellation(&self) -> CancellationToken { self.cancellation.clone() }

    /// Returns the installed application state bag, when configured.
    #[must_use] pub fn app_state(&self) -> Option<&Arc<crate::state::AppState>> { self.state_bag.as_ref() }

    /// Returns the namespaced backing state store, when configured.
    #[must_use] pub fn shared_state_store(&self) -> Option<&crate::state::NamespacedStateStore> { self.shared_state_store.as_ref() }

    /// Returns the managed-service registry, when services were registered.
    #[must_use] pub fn services(&self) -> Option<&Arc<orion_runtime::ComponentRegistry>> { self.services.as_ref() }
    /// Returns the eagerly validated [`orion_runtime::ProviderCatalog`], when configured.
    #[must_use] pub fn service_container(&self) -> Option<&Arc<std::sync::Mutex<orion_runtime::ProviderCatalog>>> { self.service_container.as_ref() }

    fn service_context(token: CancellationToken) -> CallContext {
        let bytes: [u8; 16] = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_nanos()).to_le_bytes();
        CallContext::new(TenantScope::Global, CorrelationId::new(Uuid::from_bytes(bytes)), token, ReadConsistency::Primary, ProjectionRole::Public)
    }

    /// Returns the selected listener address.
    pub const fn bind(&self) -> Option<&BindAddress> { self.bind.as_ref() }

    /// Builds the shared [`crate::route_policies::RoutePolicies`] from this
    /// app's fields (single construction site for every serve path).
    pub(crate) fn route_policies(&self) -> crate::route_policies::RoutePolicies {
        let (sec_plain, sec_tls) = match &self.security_headers {
            Some(policy) => (std::sync::Arc::from(policy.render_headers_for_transport(orion_security::TransportPosture::Plain)), std::sync::Arc::from(policy.render_headers_for_transport(orion_security::TransportPosture::Tls))),
            None => (std::sync::Arc::default(), std::sync::Arc::default()),
        };
        crate::route_policies::RoutePolicies {
            #[cfg(feature = "auth")]
            auth: self.auth.clone(),
            #[cfg(feature = "auth")]
            basic_realm: self.basic_realm.clone(), auth_challenge_extras: self.auth_challenge_extras.clone(), early_hints: self.early_hints.clone(), auth_challenge_mode: self.auth_challenge_mode, request_id_mode: self.request_id_mode, response_time_header_mode: self.response_time_header_mode, security_headers: self.security_headers.clone(), security_headers_plain: sec_plain, security_headers_tls: sec_tls, #[cfg(feature = "rest")] ip_filter: self.ip_filter.clone(), app_state: self.state_bag.clone(), namespaced_state: self.shared_state_store.clone(), json_codec: self.json_codec.clone(),
            #[cfg(not(feature = "auth"))]
            basic_realm: None,
            gzip_threshold_bytes: self.gzip_threshold_bytes,
            #[cfg(feature = "wss")]
            wss: self.wss.clone(),
            https_policy: self.https_policy,
            access_log: self.access_log.clone(),
            span_exporter: self.span_exporter.clone(),
            metrics_opt_ins: self.metrics_opt_ins, telemetry_gate: if (crate::route_policies::TelemetryOptIns { metrics: self.metrics_opt_ins, registry: self.metrics_registry.is_some(), slo: self.slo_window.is_some(), vitals: self.metrics.is_some() }.enabled()) { crate::route_policies::TelemetryGate::On } else { crate::route_policies::TelemetryGate::Off }, response_compression: self.response_compression, response_encoders: self.response_encoders.clone(), request_decoders: crate::http_gunzip::RequestDecoders::from_vec(self.request_decoders.clone()), compression_level: self.compression_level, accept_control: self.accept_control.clone(), tcp_accept_options: self.tcp_accept_options,
            health_probes: self.health_probes.clone(), health_probe_timeout_ms: self.health_probe_timeout_ms,
            #[cfg(all(feature = "resilience", feature = "toml-config"))]
            trusted_proxies: self.trusted_proxies.clone(),
            #[cfg(all(feature = "resilience", feature = "toml-config"))]
            trusted_cidrs: crate::proxy_trust::parse_trusted_cidrs(&self.trusted_proxies),
            #[cfg(not(all(feature = "resilience", feature = "toml-config")))]
            trusted_proxies: Vec::new(),
            #[cfg(not(all(feature = "resilience", feature = "toml-config")))]
            trusted_cidrs: orion_security::TrustedCidrs::default(),
            live_trusted_proxies: self.live_trusted_proxies.clone(), proxy_header: self.proxy_header.clone(), proxy_trust: self.proxy_trust,
            timeouts: self.timeouts, http_limits: self.http_limits, writer: self.writer.clone(), get_only: self.get_only, max_ranges: self.max_ranges, default_layout: self.default_layout.clone(), dispatch_profile: self.dispatch_profile, header_case: self.header_case, connection_lifetime: self.connection_lifetime, call_metadata_mode: self.call_metadata_mode, closing_behavior: self.closing_behavior,
            timeout_exempt_paths: self.timeout_exempt_paths.clone(), reuse_port: self.reuse_port, h2_settings: self.h2_settings,
            #[cfg(feature = "rest-formats")] formats_policy: self.formats_policy.clone(), #[cfg(feature = "rest-formats")] sse_hub: self.sse_hub.clone(),
            kube_probes: self.kube_probes.clone(), load_shedder: self.load_shedder.clone(), streaming_invoker: self.streaming_invoker.clone(), #[cfg(feature = "rest")] redirects: self.redirects.clone(), #[cfg(feature = "rest")] rewrites: self.rewrites.clone(), #[cfg(feature = "rest")] not_found_handler: self.not_found_handler.clone(), #[cfg(feature = "rest")] method_not_allowed_handler: self.method_not_allowed_handler.clone(),
            ..crate::route_policies::RoutePolicies::default()
        }
    }

    /// Socket-serve policies: proxy trust cleared unless Unix-socket trust was opted in.
    #[cfg(unix)]
    pub(crate) fn route_policies_unix(&self) -> crate::route_policies::RoutePolicies {
        let mut policies = self.route_policies();
        let keep_unix_trust = policies.proxy_trust.include_unix_socket();
        policies.trusted_proxies = Vec::new();
        policies.trusted_cidrs = orion_security::TrustedCidrs::default();
        policies.live_trusted_proxies = None;
        if keep_unix_trust {
            policies.proxy_trust = crate::proxy_trust::ProxyTrustConfig::default().with_unix(crate::proxy_trust::UnixForwarding::Trust);
        } else {
            policies.proxy_header = None;
            policies.proxy_trust = crate::proxy_trust::ProxyTrustConfig::default();
        }
        policies
    }

    /// Builds a socket-free [`crate::serverless::ServerlessApp`] over this
    /// app's mux, invoker, factory, hooks, admission, and route policies.
    ///
    /// # Errors
    ///
    /// Returns the `missing` dependency error when the app was built
    /// without an operation invoker.
    #[cfg(feature = "serverless")]
    pub fn to_serverless(&self) -> Result<crate::serverless::ServerlessApp, DomainError> {
        let invoker = self
            .invoker
            .clone()
            .ok_or_else(|| missing("operation invoker"))?;
        Ok(crate::serverless::ServerlessApp::from_parts(
            std::sync::Arc::clone(&self.mux),
            invoker,
            std::sync::Arc::clone(&self.factory),
            self.route_policies(),
            self.hooks.clone(),
            self.admission.clone(),
            self.services.clone(),
        ))
    }

    /// Runs the selected start mode until cancellation.
    ///
    /// # Errors
    /// Returns [`DomainError`] when the listener or worker fails.
    pub async fn run(&self) -> Result<(), DomainError> {
        Box::pin(self.run_inner()).await
    }

    pub(crate) async fn boot_services(&self) -> Result<(), DomainError> {
        let _guard = self.service_lifecycle.lock().await;
        if let Some(registry) = &self.services {
            let boot_registry = Arc::clone(registry);
            let ctx = Self::service_context(self.cancellation.clone());
            let joined = tokio::spawn(async move { boot_registry.activate_all(&ctx).await }).await;
            match joined { Ok(Ok(())) => {}, Ok(Err(error)) => return Err(error), Err(_panic) => return Err(DomainError::new(orion_contracts::ErrorKind::Internal, "SVC_PANIC", "managed service boot panicked")) }
            if let Some(state) = &self.state_bag {
                for service in registry.services() { state.set(format!("service:{}", service.name()), Arc::clone(&service)); }
            }
        }
        Ok(())
    }

    pub(crate) async fn deactivate_services(&self) {
        let _guard = self.service_lifecycle.lock().await;
        if let Some(registry) = &self.services {
            let shutdown_registry = Arc::clone(registry);
            let ctx = Self::service_context(CancellationToken::new());
            let joined = tokio::spawn(async move { shutdown_registry.deactivate_all(&ctx).await }).await;
            let outcome = match joined { Ok(result) => result, Err(_panic) => Err(DomainError::new(orion_contracts::ErrorKind::Internal, "SVC_PANIC", "managed service shutdown panicked")) };
            if let Err(error) = outcome && let Some(logger) = &self.logger {
                logger.error(&format!("managed service shutdown failed: {}", error.message()), &[]);
            }
            if let Some(state) = &self.state_bag { for name in registry.names() { state.delete(&format!("service:{name}")); } }
        }
    }

    async fn run_inner(&self) -> Result<(), DomainError> {
        if let Some(hooks) = &self.hooks {
            // Pre-ready startup hooks only: `ListenerReady` is emitted by the serving path after bind.
            let clock = orion_runtime::SystemClock::new();
            for hook in &orion_runtime::PRE_READY_STARTUP_HOOKS { let _report = hooks.emit_isolated(hook, hooks.shutdown_timeout_ms(), &clock); }
        }
        if let Some(probes) = &self.kube_probes {
            probes.mark_started();
        }
        #[cfg(all(feature = "resilience", feature = "toml-config"))]
        let mut config_listener_id: Option<u64> = None;
        #[cfg(all(feature = "resilience", feature = "toml-config"))]
        if let Some((handle, gate)) = self.config_handle.clone() {
            let listener_gate = Arc::clone(&gate);
            config_listener_id = handle
                .add_listener(Arc::new(move |cfg: &crate::config_reload::OperationalConfig| {
                    if listener_gate.reload((*cfg).clone()).is_err() {
                        listener_gate.record_rejection();
                    }
                }))
                .ok();
            if let Ok(snapshot) = handle.snapshot() {
                if gate.reload((*snapshot).clone()).is_err() {
                    gate.record_rejection();
                }
            } else {
                gate.record_rejection();
            }
        }
        let drain_task = self.kube_probes.as_ref().map(|probes| {
            let probes = Arc::clone(probes);
            let token = self.cancellation.clone();
            tokio::spawn(async move {
                crate::http_server::wait_cancelled(&token).await;
                probes.begin_drain();
            })
        });
        #[cfg(all(feature = "resilience", feature = "toml-config"))]
        let reload_task = crate::app_reload::spawn(self.reload.as_ref(), &self.cancellation)
            .unwrap_or_default();
        #[cfg(not(all(feature = "resilience", feature = "toml-config")))]
        let reload_task: crate::app_reload::ReloadTask = Vec::new();
        let shutdown_task = crate::app_signal::spawn_shutdown(self.cancellation.clone());
        let boot_error = self.boot_services().await.err();
        let result = if let Some(error) = boot_error { Err(error) } else { match self.mode {
            StartMode::Embedded => Ok(()),
            StartMode::WorkOnly => self.run_work().await,
            StartMode::Serve => Box::pin(self.run_serve()).await,
            StartMode::ServeAndWork | StartMode::All => {
            tokio::select! {
                    result = Box::pin(self.run_serve()) => result,
                    result = self.run_work() => result,
                }
            }
            }
        };
        if let Some(probes) = &self.kube_probes {
            probes.begin_drain();
        }
        if let Some(task) = drain_task { task.abort(); }
        shutdown_task.abort();
        #[cfg(all(feature = "resilience", feature = "toml-config"))]
        if let (Some(id), Some((handle, _gate))) = (config_listener_id, &self.config_handle) {
            let _ = handle.remove_listener(id);
        }
        #[cfg(all(feature = "resilience", feature = "toml-config"))]
        crate::app_reload::abort(reload_task);
        #[cfg(not(all(feature = "resilience", feature = "toml-config")))]
        let _ = reload_task;
        self.deactivate_services().await;
        if let Some(hooks) = &self.hooks {
            // Isolated teardown: a panicking or timed-out observer
            // never blocks the remaining hooks or the flush below.
            let terminal_code = result.as_ref().err().map(orion_contracts::DomainError::code);
            let _report = hooks.shutdown_isolated_with_error(hooks.shutdown_timeout_ms(), &orion_runtime::SystemClock::new(), terminal_code);
        }
        if let Some(access_log) = &self.access_log {
            access_log.flush_sink();
            access_log.close_sink();
        }
        if let Some(logger) = &self.logger {
            logger.flush();
            logger.close();
        }
        if let Some(span_exporter) = &self.span_exporter {
            span_exporter.shutdown();
        }
        result
    }

    async fn run_serve(&self) -> Result<(), DomainError> {
        let Some(bind) = self.bind.as_ref() else {
            return Err(missing("listener address"));
        };
        match bind {
            BindAddress::Tcp(addr) => self.serve_tcp(*addr).await,
            #[cfg(feature = "http3")]
            BindAddress::Udp(addr) => Box::pin(self.serve_udp(*addr)).await,
            #[cfg(not(feature = "http3"))]
            BindAddress::Udp(_) => Err(unsupported("udp listener")),
            #[cfg(all(feature = "uds", unix))]
            BindAddress::Unix(path) => {
                crate::uds_server::serve_http_unix_with_drain_ms(
                    path.clone(),
                    Arc::clone(&self.mux),
                    Arc::clone(self.invoker.as_ref().ok_or_else(|| missing("operation invoker"))?),
                    Arc::clone(&self.factory),
                    self.admission.clone(),
                    self.route_policies_unix(),
                    self.cancellation.clone(),
                    self.uds_peer_policy.clone(),
                    self.hooks.clone(),
                    self.shutdown_drain_ms,
                    self.unix_socket_mode,
                )
                .await
            }
            #[cfg(all(unix, not(feature = "uds")))]
            BindAddress::Unix(_) => Err(unsupported("uds feature disabled")),
        }
    }

    #[cfg(feature = "http3")]
    async fn serve_udp(&self, addr: SocketAddr) -> Result<(), DomainError> {
        let mut policies = self.route_policies();
        policies.accept_control = None;
        policies.tcp_accept_options = crate::tcp_accept::TcpAcceptOptions::default();
        let invoker = Arc::clone(self.invoker.as_ref().ok_or_else(|| missing("operation invoker"))?);
        self.run_with_optional_admin(Box::pin(crate::h3_server::serve_h3_with_drain_ms(
            addr,
            self.h3_tls.clone(),
            Arc::clone(&self.mux),
            invoker,
            Arc::clone(&self.factory),
            self.admission.clone(),
            policies,
            self.cancellation.clone(),
            self.hooks.clone(),
            self.shutdown_drain_ms,
        )))
        .await
    }

    async fn serve_tcp(&self, addr: SocketAddr) -> Result<(), DomainError> {
        let policies = self.route_policies();
        let invoker = Arc::clone(self.invoker.as_ref().ok_or_else(|| missing("operation invoker"))?);
        #[cfg(all(feature = "rest", feature = "tls"))]
        let serve_fut: orion_contracts::BoxFuture<'_, Result<(), DomainError>> = if let Some(tls) = &self.tls {
            Box::pin(crate::https_server::serve_https_with_drain_ms(
                addr,
                tls.clone(),
                Arc::clone(&self.mux),
                invoker,
                Arc::clone(&self.factory),
                self.admission.clone(),
                policies,
                self.cancellation.clone(),
                self.hooks.clone(),
                self.shutdown_drain_ms,
            ))
        } else {
            Box::pin(serve_http_with_drain_ms(
                addr,
                Arc::clone(&self.mux),
                invoker,
                Arc::clone(&self.factory),
                self.admission.clone(),
                policies,
                self.cancellation.clone(),
                self.hooks.clone(),
                self.shutdown_drain_ms,
            ))
        };
        #[cfg(not(all(feature = "rest", feature = "tls")))]
        let serve_fut = serve_http_with_drain_ms(
            addr,
            Arc::clone(&self.mux),
            invoker,
            Arc::clone(&self.factory),
            self.admission.clone(),
            policies,
            self.cancellation.clone(),
            self.hooks.clone(),
            self.shutdown_drain_ms,
        );
        self.run_with_optional_admin(serve_fut).await
    }

    async fn run_with_optional_admin<F>(
        &self,
        serve_fut: F,
    ) -> Result<(), DomainError>
    where
        F: std::future::Future<Output = Result<(), DomainError>>,
    {
        let flush_task = (self.span_flush_interval_ms > 0)
            .then(|| self.span_exporter.as_ref().map(|runtime| runtime.spawn_periodic_flush(
                std::time::Duration::from_millis(self.span_flush_interval_ms), self.cancellation.clone())))
            .flatten();
        let result = match self.admin_bind {
            Some(admin) => {
                let admin_runtime = crate::http_server::AdminRuntimeConfig {
                    metrics: self.metrics.clone(), container: self.service_container.clone(), probe_config: self.probe_config.clone(),
                    registry: self.metrics_registry.clone(), slo: self.slo_window,
                    span_runtime: self.span_exporter.clone(), stats_reporter: self.stats_reporter.clone(),
                    health_probes: self.health_probes.clone(), health_probe_timeout_ms: self.health_probe_timeout_ms,
                    admission: self.admission.clone(), access_log: self.access_log.clone(),
                    trusted_proxies: self.trusted_proxies.clone(), live_trusted_proxies: self.live_trusted_proxies.clone(), timeouts: Some(self.timeouts),
                    accept_control: self.accept_control.clone(),
                    tcp_accept_options: self.tcp_accept_options, started_at: Some(self.started_at), #[cfg(all(feature = "resilience", feature = "toml-config"))] operational_config: self.operational_config.clone(), #[cfg(all(feature = "resilience", feature = "toml-config"))] operational_gate: self.live_gate.clone(),
                    profile_last_capture_secs: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)), max_connections: self.admin_max_connections, max_body_bytes: self.admin_max_body_bytes, profile_cooldown_secs: self.profile_cooldown_secs, profiler: self.profiler.clone(), authorizer: self.admin_authorizer.clone(),
                };
                tokio::select! {
                    result = serve_fut => result,
                    result = crate::http_server::serve_admin_runtime(
                        admin,
                        self.cancellation.clone(),
                        admin_runtime,
                    ) => result,
                }
            }
            None => serve_fut.await,
        };
        if let Some(handle) = flush_task {
            handle.abort();
        }
        result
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
            let ctx = crate::state::attach_dispatch_extensions(
                ctx,
                crate::state::DispatchExtensions { app_state: self.state_bag.clone(), namespaced_state: self.shared_state_store.clone(), json_codec: self.json_codec.clone(), max_ranges: self.route_policies().max_ranges, default_layout: self.route_policies().default_layout, #[cfg(feature = "resilience")] durable_scope: None },
                0,
            );
            let call = OperationCall { operation: String::from("work.tick"), payload: Vec::new(), metadata: std::collections::BTreeMap::new() };
            let headers = std::collections::BTreeMap::new();
            let request = PipelineRequest::new(&ctx, &call, invoker.as_ref(), &headers, "WORK", "/work");
            let request = match &self.state_bag {
                Some(state) => request.with_app_state(Arc::clone(state)),
                None => request,
            };
            let _ = (self.factory)().invoke(request).await?;
            tokio::select! {
                () = cancellation.wait() => break,
                () = tokio::time::sleep(std::time::Duration::from_millis(50)) => {}
            }
        }
        Ok(())
    }
}
