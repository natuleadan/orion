//! Runnable application assembled by [`crate::AppBuilder`](crate::builder::AppBuilder).

use std::net::SocketAddr;
use std::sync::Arc;

use orion_contracts::{
    CallContext, CancellationToken, CorrelationId, DomainError, OperationCall, OperationInvoker,
    ProjectionRole, ReadConsistency, TenantScope, Uuid,
};

use crate::builder::missing;
#[cfg(any(not(feature = "http3"), all(unix, not(feature = "uds"))))]
use crate::builder::unsupported;
use crate::http_server::serve_http_with_drain_ms;
use crate::mux::ProtocolMux;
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
    pub(crate) mode: StartMode,
    pub(crate) bind: Option<BindAddress>,
    pub(crate) admin_bind: Option<SocketAddr>,
    pub(crate) probe_config: Option<crate::mux::ProbeConfig>,
    pub(crate) admission: Option<crate::admission::ConnectionAdmission>,
    #[cfg(feature = "auth")]
    pub(crate) auth: Option<Arc<orion_auth::AuthRouter>>,
    #[cfg(feature = "wss")]
    pub(crate) wss: Option<Arc<crate::wss_gateway::WssGateway>>,
    pub(crate) https_policy: HttpsPolicy,
    pub(crate) metrics: Option<Arc<crate::admission::ProviderVitals>>,
    #[cfg(feature = "rest-formats")] pub(crate) formats_policy: crate::formats_policy::FormatsPolicy,
    pub(crate) access_log: Option<crate::access_log::AccessLogRuntime>,
    pub(crate) span_exporter: Option<crate::server_span::SpanRuntime>,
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
    pub(crate) shutdown_drain_ms: u64,
    pub(crate) timeouts: crate::server_config::ServerTimeouts,
    pub(crate) http_limits: crate::server_config::HttpLimits,
    pub(crate) dispatch_profile: crate::server_config::DispatchProfile,
    pub(crate) header_case: crate::server_config::HeaderCasePolicy,
    pub(crate) connection_lifetime: crate::server_config::ConnectionLifetime,
    pub(crate) timeout_exempt_paths: Vec<String>,
    pub(crate) h2_settings: crate::h2_settings::H2Settings,
    #[cfg(feature = "http3")]
    pub(crate) h3_tls: Option<(Vec<u8>, Vec<u8>)>,
    #[cfg(all(feature = "rest", feature = "tls"))]
    pub(crate) tls: Option<orion_transport_rest::ReloadableTlsAcceptor>,
    #[cfg(feature = "rest-formats")]
    pub(crate) sse_hub: Option<Arc<crate::sse_hub::SseHub>>,
    pub(crate) hooks: Option<Arc<orion_runtime::HookRegistry>>,
    pub(crate) uds_peer_policy: Option<crate::peer_auth::UdsPeerPolicy>,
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
    pub(crate) config_center: Option<(
        Arc<orion_runtime::LiveConfig<crate::config_reload::OperationalConfig>>,
        Arc<crate::config_reload::FlagGateGuard>,
    )>,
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
            // Pre-ready startup hooks only: `ListenerReady` is emitted
            // by the serving path after the listener is bound.
            let clock = orion_runtime::SystemClock::new();
            for hook in &orion_runtime::PRE_READY_STARTUP_HOOKS {
                let _report = hooks.emit_isolated(hook, hooks.shutdown_timeout_ms(), &clock);
            }
        }
        if let Some(probes) = &self.kube_probes {
            probes.mark_started();
        }
        #[cfg(all(feature = "resilience", feature = "toml-config"))]
        let mut config_listener_id: Option<u64> = None;
        #[cfg(all(feature = "resilience", feature = "toml-config"))]
        if let Some((center, gate)) = self.config_center.clone() {
            let listener_gate = Arc::clone(&gate);
            config_listener_id = center
                .add_listener(Arc::new(move |cfg: &crate::config_reload::OperationalConfig| {
                    if listener_gate.reload((*cfg).clone()).is_err() {
                        listener_gate.record_rejection();
                    }
                }))
                .ok();
            if let Ok(snapshot) = center.snapshot() {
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
        if let Some(probes) = &self.kube_probes {
            probes.begin_drain();
        }
        if let Some(task) = drain_task {
            task.abort();
        }
        #[cfg(all(feature = "resilience", feature = "toml-config"))]
        if let (Some(id), Some((center, _gate))) = (config_listener_id, &self.config_center) {
            let _ = center.remove_listener(id);
        }
        #[cfg(all(feature = "resilience", feature = "toml-config"))]
        crate::app_reload::abort(reload_task);
        #[cfg(not(all(feature = "resilience", feature = "toml-config")))]
        let _ = reload_task;
        if let Some(hooks) = &self.hooks {
            // Isolated teardown: a panicking or timed-out observer
            // never blocks the remaining hooks or the flush below.
            let _report = hooks.shutdown_isolated(
                hooks.shutdown_timeout_ms(),
                &orion_runtime::SystemClock::new(),
            );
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
            BindAddress::Udp(addr) => self.serve_udp(*addr).await,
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
                    crate::route_policies::RoutePolicies {
                        #[cfg(feature = "auth")]
                        auth: self.auth.clone(),
                        #[cfg(feature = "wss")]
                        wss: self.wss.clone(),
                        https_policy: self.https_policy,
                        access_log: self.access_log.clone(),
                        span_exporter: self.span_exporter.clone(),
                        metrics_opt_ins: self.metrics_opt_ins, red_metrics: self.metrics_opt_ins.red || self.metrics_opt_ins.status || self.metrics_opt_ins.duration || self.metrics_registry.is_some(), response_compression: self.response_compression, compression_level: self.compression_level, accept_control: self.accept_control.clone(), tcp_accept_options: self.tcp_accept_options,
                        health_probes: self.health_probes.clone(),
                        timeouts: self.timeouts, http_limits: self.http_limits, dispatch_profile: self.dispatch_profile, header_case: self.header_case, connection_lifetime: self.connection_lifetime,
                        timeout_exempt_paths: self.timeout_exempt_paths.clone(),
                        h2_settings: self.h2_settings,
                        #[cfg(feature = "rest-formats")]
                        formats_policy: self.formats_policy.clone(),
                        #[cfg(feature = "rest-formats")]
                        sse_hub: self.sse_hub.clone(),
                        kube_probes: self.kube_probes.clone(), load_shedder: self.load_shedder.clone(), streaming_invoker: self.streaming_invoker.clone(), #[cfg(feature = "rest")] not_found_handler: self.not_found_handler.clone(), #[cfg(feature = "rest")] method_not_allowed_handler: self.method_not_allowed_handler.clone(),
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

    #[cfg(feature = "http3")]
    async fn serve_udp(&self, addr: SocketAddr) -> Result<(), DomainError> {
        let policies = crate::route_policies::RoutePolicies {
            #[cfg(feature = "auth")]
            auth: self.auth.clone(),
            #[cfg(feature = "wss")]
            wss: self.wss.clone(),
            https_policy: self.https_policy,
            access_log: self.access_log.clone(),
            span_exporter: self.span_exporter.clone(),
            metrics_opt_ins: self.metrics_opt_ins,
            red_metrics: self.metrics_opt_ins.red || self.metrics_opt_ins.status || self.metrics_opt_ins.duration || self.metrics_registry.is_some(),
            response_compression: self.response_compression,
            compression_level: self.compression_level,
            health_probes: self.health_probes.clone(),
            #[cfg(all(feature = "resilience", feature = "toml-config"))]
            trusted_proxies: self.trusted_proxies.clone(),
            #[cfg(all(feature = "resilience", feature = "toml-config"))]
            trusted_cidrs: crate::proxy_trust::parse_trusted_cidrs(&self.trusted_proxies),
            #[cfg(not(all(feature = "resilience", feature = "toml-config")))]
            trusted_proxies: Vec::new(),
            #[cfg(not(all(feature = "resilience", feature = "toml-config")))]
            trusted_cidrs: orion_security::TrustedCidrs::default(),
            live_trusted_proxies: self.live_trusted_proxies.clone(),
            timeouts: self.timeouts, http_limits: self.http_limits, dispatch_profile: self.dispatch_profile, header_case: self.header_case, connection_lifetime: self.connection_lifetime,
            timeout_exempt_paths: self.timeout_exempt_paths.clone(),
            h2_settings: self.h2_settings,
            #[cfg(feature = "rest-formats")]
            formats_policy: self.formats_policy.clone(),
            #[cfg(feature = "rest-formats")]
            sse_hub: self.sse_hub.clone(),
            kube_probes: self.kube_probes.clone(), load_shedder: self.load_shedder.clone(), streaming_invoker: self.streaming_invoker.clone(), #[cfg(feature = "rest")] not_found_handler: self.not_found_handler.clone(), #[cfg(feature = "rest")] method_not_allowed_handler: self.method_not_allowed_handler.clone(),
            ..crate::route_policies::RoutePolicies::default()
        };
        let invoker = Arc::clone(self.invoker.as_ref().ok_or_else(|| missing("operation invoker"))?);
        self.run_with_optional_admin(crate::h3_server::serve_h3_with_drain_ms(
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
        ))
        .await
    }

    async fn serve_tcp(&self, addr: SocketAddr) -> Result<(), DomainError> {
        let policies = crate::route_policies::RoutePolicies {
            #[cfg(feature = "auth")]
            auth: self.auth.clone(),
            #[cfg(feature = "wss")]
            wss: self.wss.clone(),
            https_policy: self.https_policy,
            access_log: self.access_log.clone(),
            span_exporter: self.span_exporter.clone(),
            metrics_opt_ins: self.metrics_opt_ins, red_metrics: self.metrics_opt_ins.red || self.metrics_opt_ins.status || self.metrics_opt_ins.duration || self.metrics_registry.is_some(), response_compression: self.response_compression, compression_level: self.compression_level, accept_control: self.accept_control.clone(), tcp_accept_options: self.tcp_accept_options,
            health_probes: self.health_probes.clone(),
            #[cfg(all(feature = "resilience", feature = "toml-config"))]
            trusted_proxies: self.trusted_proxies.clone(),
            #[cfg(all(feature = "resilience", feature = "toml-config"))]
            trusted_cidrs: crate::proxy_trust::parse_trusted_cidrs(&self.trusted_proxies),
            #[cfg(not(all(feature = "resilience", feature = "toml-config")))]
            trusted_proxies: Vec::new(),
            #[cfg(not(all(feature = "resilience", feature = "toml-config")))]
            trusted_cidrs: orion_security::TrustedCidrs::default(),
            live_trusted_proxies: self.live_trusted_proxies.clone(),
            timeouts: self.timeouts, http_limits: self.http_limits, dispatch_profile: self.dispatch_profile, header_case: self.header_case, connection_lifetime: self.connection_lifetime,
            timeout_exempt_paths: self.timeout_exempt_paths.clone(),
            h2_settings: self.h2_settings,
            #[cfg(feature = "rest-formats")]
            formats_policy: self.formats_policy.clone(),
            #[cfg(feature = "rest-formats")]
            sse_hub: self.sse_hub.clone(),
            kube_probes: self.kube_probes.clone(), load_shedder: self.load_shedder.clone(), streaming_invoker: self.streaming_invoker.clone(), #[cfg(feature = "rest")] not_found_handler: self.not_found_handler.clone(), #[cfg(feature = "rest")] method_not_allowed_handler: self.method_not_allowed_handler.clone(),
            ..crate::route_policies::RoutePolicies::default()
        };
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
        match self.admin_bind {
            Some(admin) => {
                let admin_runtime = crate::http_server::AdminRuntimeConfig {
                    metrics: self.metrics.clone(),
                    probe_config: self.probe_config.clone(),
                    registry: self.metrics_registry.clone(),
                    slo: self.slo_window,
                    span_runtime: self.span_exporter.clone(),
                    health_probes: self.health_probes.clone(),
                    admission: self.admission.clone(),
                    access_log: self.access_log.clone(),
                    trusted_proxies: self.trusted_proxies.clone(),
                    live_trusted_proxies: self.live_trusted_proxies.clone(),
                    timeouts: Some(self.timeouts),
                    accept_control: self.accept_control.clone(),
                    tcp_accept_options: self.tcp_accept_options,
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
