//! SIGHUP-driven operational config reload wiring for the composition root.

use tokio::task::JoinHandle;

#[cfg(feature = "resilience")]
use std::sync::Arc;

pub(crate) type ReloadTask = Vec<JoinHandle<Result<(), orion_contracts::DomainError>>>;

#[cfg(all(feature = "rest", feature = "tls"))]
pub(crate) type TlsReloadWiring = (
    crate::tls_wiring::PemReloadSource,
    Arc<crate::tls_wiring::TlsReloadBridge>,
);

#[cfg(all(feature = "resilience", feature = "toml-config"))]
pub(crate) type ReloadWiring = (
    crate::config_reload::FileConfigSource,
    Arc<crate::config_reload::FlagGateGuard>,
);

#[cfg(all(feature = "resilience", feature = "toml-config"))]
#[cfg(all(feature = "resilience", feature = "toml-config"))]
#[derive(Default)]
pub(crate) struct ReloadConfig {
    pub config: Option<ReloadWiring>,
    #[cfg(all(feature = "rest", feature = "tls"))]
    pub tls: Option<TlsReloadWiring>,
}

#[cfg(all(feature = "resilience", feature = "toml-config"))]
pub(crate) fn spawn(
    reload: Option<&ReloadConfig>,
    cancellation: &orion_contracts::CancellationToken,
) -> Option<ReloadTask> {
    let reload = reload?;
    let mut tasks = Vec::new();
    if let Some((source, gate)) = reload.config.as_ref() {
        let source = source.clone();
        let gate = Arc::clone(gate);
        let token = cancellation.clone();
        tasks.push(tokio::spawn(async move {
            crate::config_reload::run_config_reload_loop(source, &gate, token).await
        }));
    }
    #[cfg(all(feature = "rest", feature = "tls"))]
    if let Some((pem, bridge)) = reload.tls.clone() {
        let token = cancellation.clone();
        tasks.push(tokio::spawn(async move {
            crate::tls_wiring::run_tls_reload_loop(pem, &bridge, token).await
        }));
    }
    if tasks.is_empty() { None } else { Some(tasks) }
}

pub(crate) fn abort(
    task: ReloadTask,
) {
    #[cfg(all(feature = "resilience", feature = "toml-config"))]
    for task in task {
        task.abort();
    }
    #[cfg(not(all(feature = "resilience", feature = "toml-config")))]
    let _ = task;
}

#[cfg(all(feature = "resilience", feature = "toml-config"))]
pub(crate) fn bind_live_config(
    gate: &Arc<crate::config_reload::FlagGateGuard>,
    admission: Option<crate::admission::ConnectionAdmission>,
    limiter: Option<Arc<std::sync::Mutex<orion_resilience::RateLimiter>>>,
    trusted: Option<crate::proxy_trust::LiveTrustedProxies>,
    logger: Option<crate::app_logger::AppLogger>,
) {
    gate.subscribe(move |cfg| {
        if let Some(ref adm) = admission {
            adm.reconfigure(cfg.max_connections(), cfg.max_concurrent_requests());
        }
        if let Some(ref lim) = limiter
            && let Ok(mut guard) = lim.lock()
        {
            guard.set_limit(cfg.rate_limit_per_minute());
        }
        if let Some(ref slot) = trusted
            && let Ok(mut guard) = slot.write()
        {
            *guard = (cfg.trusted_proxies().to_vec(), crate::proxy_trust::parse_trusted_cidrs(cfg.trusted_proxies()));
        }
        if let Some(ref app_log) = logger
            && let Ok(level) = cfg.log_level().parse::<orion_contracts::LogLevel>()
        {
            app_log.set_min_level(level);
        }
    });
}

#[cfg(all(feature = "resilience", feature = "toml-config"))]
impl crate::builder::AppBuilder {
    /// Enables the SIGHUP reload loop driven by `source` and `gate`.
    #[must_use]
    pub fn with_config_reload(
        mut self,
        source: crate::config_reload::FileConfigSource,
        gate: Arc<crate::config_reload::FlagGateGuard>,
    ) -> Self {
        self.reload.get_or_insert_with(ReloadConfig::default).config = Some((source, gate));
        self
    }

    /// Binds a live [`crate::config_reload::FlagGateGuard`] without spawning a SIGHUP task.
    #[must_use]
    pub fn with_live_config(
        mut self,
        gate: Arc<crate::config_reload::FlagGateGuard>,
    ) -> Self {
        self.live_config = Some(gate);
        self
    }
}

#[cfg(all(feature = "resilience", feature = "toml-config", feature = "rest", feature = "tls"))]
impl crate::builder::AppBuilder {
    /// Enables SIGHUP rotation of PEM material through `bridge`.
    #[must_use]
    pub fn with_tls_reload(
        mut self,
        source: crate::tls_wiring::PemReloadSource,
        bridge: Arc<crate::tls_wiring::TlsReloadBridge>,
    ) -> Self {
        self.tls = Some(bridge.acceptor());
        self.reload.get_or_insert_with(ReloadConfig::default).tls = Some((source, bridge));
        self
    }
}
