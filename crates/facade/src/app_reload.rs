//! SIGHUP-driven operational config reload wiring for the composition root.

use tokio::task::JoinHandle;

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
    let (source, gate) = reload.config.as_ref()?;
    let source = source.clone();
    let gate = Arc::clone(gate);
    let cancellation = cancellation.clone();
    let tls_token = cancellation.clone();
    let mut tasks = vec![tokio::spawn(async move {
        crate::config_reload::run_config_reload_loop(source, &gate, cancellation).await
    })];
    #[cfg(all(feature = "rest", feature = "tls"))]
    if let Some((pem, bridge)) = reload.tls.clone() {
        tasks.push(tokio::spawn(async move {
            crate::tls_wiring::run_tls_reload_loop(pem, &bridge, tls_token).await
        }));
    }
    Some(tasks)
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
        self.reload.get_or_insert_with(ReloadConfig::default).tls = Some((source, bridge));
        self
    }
}
