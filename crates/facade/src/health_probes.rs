//! Shipped health indicators built on standard-library sources only.


use orion_contracts::CancellationToken;

/// Liveness indicator tied to the application cancellation token.
#[derive(Debug, Clone)]
pub struct ProcessLivenessIndicator {
    cancellation: CancellationToken,
}

impl ProcessLivenessIndicator {
    /// Creates an indicator reporting degraded once `cancellation` fires.
    #[must_use]
    pub fn new(cancellation: CancellationToken) -> Self {
        Self { cancellation }
    }
}

impl orion_contracts::HealthProbe for ProcessLivenessIndicator {
    fn health(&self) -> orion_contracts::BoxFuture<'_, Result<orion_contracts::PoolHealth, orion_contracts::DomainError>> {
        let cancelled = self.cancellation.is_cancelled();
        Box::pin(async move {
            Ok(orion_contracts::PoolHealth {
                state: if cancelled {
                    orion_contracts::PoolHealthState::Saturated
                } else {
                    orion_contracts::PoolHealthState::Healthy
                },
                utilization_pct: 0,
            })
        })
    }

    fn liveness_verdict(&self) -> orion_contracts::BoxFuture<'_, Result<orion_contracts::HealthVerdict, orion_contracts::DomainError>> {
        let cancelled = self.cancellation.is_cancelled();
        Box::pin(async move {
            Ok(if cancelled {
                orion_contracts::HealthVerdict::Degraded
            } else {
                orion_contracts::HealthVerdict::Ok
            })
        })
    }
}

/// Readiness indicator over the admission provider health snapshot.
#[derive(Debug, Clone)]
pub struct PoolHealthProbe {
    health: std::sync::Arc<crate::admission::ProviderVitals>,
}

impl PoolHealthProbe {
    /// Creates an indicator delegating to the provider health source.
    #[must_use]
    pub fn new(health: std::sync::Arc<crate::admission::ProviderVitals>) -> Self {
        Self { health }
    }
}

impl orion_contracts::HealthProbe for PoolHealthProbe {
    fn health(&self) -> orion_contracts::BoxFuture<'_, Result<orion_contracts::PoolHealth, orion_contracts::DomainError>> {
        self.health.health()
    }
}

/// Readiness indicator over a cgroup memory limit file.
#[derive(Debug, Clone)]
pub struct CgroupMemoryIndicator {
    path: std::path::PathBuf,
}

impl CgroupMemoryIndicator {
    /// Creates an indicator reading the limit from `path`.
    #[must_use]
    pub fn new(path: impl AsRef<std::path::Path>) -> Self {
        Self { path: path.as_ref().to_path_buf() }
    }

    /// Creates an indicator for the standard cgroup v2 memory limit path.
    #[must_use]
    pub fn system_default() -> Self {
        Self::new("/sys/fs/cgroup/memory.max")
    }

    fn limit_present(&self) -> bool {
        orion_runtime::read_cgroup_limit(&self.path).is_some_and(|limit| limit > 0)
    }
}

impl orion_contracts::HealthProbe for CgroupMemoryIndicator {
    fn health(&self) -> orion_contracts::BoxFuture<'_, Result<orion_contracts::PoolHealth, orion_contracts::DomainError>> {
        let present = self.limit_present();
        Box::pin(async move {
            Ok(orion_contracts::PoolHealth {
                state: if present {
                    orion_contracts::PoolHealthState::Healthy
                } else {
                    orion_contracts::PoolHealthState::Degraded
                },
                utilization_pct: 0,
            })
        })
    }

    fn readiness_verdict(&self) -> orion_contracts::BoxFuture<'_, Result<orion_contracts::HealthVerdict, orion_contracts::DomainError>> {
        let present = self.limit_present();
        Box::pin(async move {
            Ok(if present {
                orion_contracts::HealthVerdict::Ok
            } else {
                orion_contracts::HealthVerdict::Degraded
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use orion_contracts::HealthProbe as _;
    use orion_contracts::{CancellationToken, HealthVerdict};

    use super::{CgroupMemoryIndicator, PoolHealthProbe, ProcessLivenessIndicator};

    #[tokio::test]
    async fn process_liveness_degrades_once_cancelled() {
        let token = CancellationToken::new();
        let indicator = ProcessLivenessIndicator::new(token.clone());
        assert_eq!(indicator.liveness_verdict().await.expect("liveness"), HealthVerdict::Ok);
        token.cancel();
        assert_eq!(
            indicator.liveness_verdict().await.expect("liveness"),
            HealthVerdict::Degraded,
            "cancellation degrades liveness"
        );
    }

    #[tokio::test]
    async fn cgroup_indicator_reads_the_limit_file() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |duration| duration.as_nanos());
        let path = std::env::temp_dir().join(format!("orion-cgroup-test-{}-{unique}", std::process::id()));
        std::fs::write(&path, "1073741824\n").expect("write limit fixture");
        let present = CgroupMemoryIndicator::new(&path);
        assert_eq!(present.readiness_verdict().await.expect("readiness"), HealthVerdict::Ok);
        let missing = CgroupMemoryIndicator::new(path.with_extension("absent"));
        assert_eq!(
            missing.readiness_verdict().await.expect("readiness"),
            HealthVerdict::Degraded,
            "unreadable limit degrades readiness"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn pool_indicator_mirrors_provider_health() {
        let provider = Arc::new(crate::admission::ProviderVitals::new());
        let indicator = PoolHealthProbe::new(Arc::clone(&provider));
        assert_eq!(
            indicator.readiness_verdict().await.expect("readiness"),
            HealthVerdict::Ok,
            "fresh provider pool reads healthy via the default mapping"
        );
    }
}
