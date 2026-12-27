//! Shipped health indicators built on standard-library sources only.


use orion_contracts::CancellationToken;

/// Shared registered health indicators evaluated on public and admin probes.
#[derive(Clone)]
pub(crate) struct RegisteredHealthProbes(
    pub(crate) std::sync::Arc<[(String, std::sync::Arc<dyn orion_contracts::HealthProbe + Send + Sync>)]>,
);

impl Default for RegisteredHealthProbes {
    fn default() -> Self {
        Self(std::sync::Arc::from([]))
    }
}

impl core::fmt::Debug for RegisteredHealthProbes {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("RegisteredHealthProbes")
            .field("count", &self.0.len())
            .finish_non_exhaustive()
    }
}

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
    current_path: Option<std::path::PathBuf>,
    degraded_threshold_pct: u8,
    discover: bool,
}

impl CgroupMemoryIndicator {
    /// Creates an indicator reading the limit from `path`.
    #[must_use]
    pub fn new(path: impl AsRef<std::path::Path>) -> Self {
        Self {
            path: path.as_ref().to_path_buf(),
            current_path: None,
            degraded_threshold_pct: 90,
            discover: false,
        }
    }

    /// Creates an indicator for the standard cgroup v2 memory limit path.
    #[must_use]
    pub fn system_default() -> Self {
        Self::new("/sys/fs/cgroup/memory.max")
    }

    /// Creates an indicator discovering the process cgroup (v1 or v2) and
    /// checking effective pressure (usage minus reclaimable cache).
    #[must_use]
    pub fn system_default_with_pressure() -> Self {
        let mut indicator = Self::system_default().with_current_path("/sys/fs/cgroup/memory.current", 90);
        indicator.discover = true;
        indicator
    }

    /// Configures the current-usage file and saturation percentage threshold (`1..=100`).
    #[must_use]
    pub fn with_current_path(
        mut self,
        path: impl AsRef<std::path::Path>,
        degraded_threshold_pct: u8,
    ) -> Self {
        self.current_path = Some(path.as_ref().to_path_buf());
        self.degraded_threshold_pct = degraded_threshold_pct.clamp(1, 100);
        self
    }

    fn sample(&self) -> (orion_contracts::PoolHealthState, u8) {
        if self.discover
            && let Some(snapshot) = orion_runtime::discover_memory(
                std::path::Path::new("/proc/self/cgroup"),
                std::path::Path::new("/sys/fs/cgroup"),
            )
        {
            let pct_u64 = (u128::from(snapshot.effective_bytes()).saturating_mul(100) / u128::from(snapshot.limit_bytes)).min(100);
            let utilization_pct = u8::try_from(pct_u64).unwrap_or(100);
            let state = if utilization_pct >= self.degraded_threshold_pct {
                orion_contracts::PoolHealthState::Saturated
            } else {
                orion_contracts::PoolHealthState::Healthy
            };
            return (state, utilization_pct);
        }
        let Some(limit) = orion_runtime::read_cgroup_limit(&self.path).filter(|&limit| limit > 0) else {
            return (orion_contracts::PoolHealthState::Degraded, 0);
        };
        let Some(current_path) = &self.current_path else {
            return (orion_contracts::PoolHealthState::Healthy, 0);
        };
        let current = orion_runtime::read_cgroup_limit(current_path).or_else(|| {
            if self.discover {
                orion_runtime::vm_rss_bytes(std::path::Path::new("/proc/self/status"))
            } else {
                None
            }
        });
        let Some(current) = current else {
            return (orion_contracts::PoolHealthState::Degraded, 0);
        };
        let pct_u64 = (u128::from(current).saturating_mul(100) / u128::from(limit)).min(100);
        let utilization_pct = u8::try_from(pct_u64).unwrap_or(100);
        let state = if utilization_pct >= self.degraded_threshold_pct {
            orion_contracts::PoolHealthState::Saturated
        } else {
            orion_contracts::PoolHealthState::Healthy
        };
        (state, utilization_pct)
    }
}

impl orion_contracts::HealthProbe for CgroupMemoryIndicator {
    fn health(&self) -> orion_contracts::BoxFuture<'_, Result<orion_contracts::PoolHealth, orion_contracts::DomainError>> {
        let (state, utilization_pct) = self.sample();
        Box::pin(async move {
            Ok(orion_contracts::PoolHealth { state, utilization_pct })
        })
    }

    fn readiness_verdict(&self) -> orion_contracts::BoxFuture<'_, Result<orion_contracts::HealthVerdict, orion_contracts::DomainError>> {
        let (state, _) = self.sample();
        Box::pin(async move {
            Ok(match state {
                orion_contracts::PoolHealthState::Healthy => orion_contracts::HealthVerdict::Ok,
                _ => orion_contracts::HealthVerdict::Degraded,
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
    async fn pool_indicator_mirrors_provider_vitals() {
        let provider = Arc::new(crate::admission::ProviderVitals::new());
        let indicator = PoolHealthProbe::new(Arc::clone(&provider));
        assert_eq!(
            indicator.readiness_verdict().await.expect("readiness"),
            HealthVerdict::Ok,
            "fresh provider pool reads healthy via the default mapping"
        );
    }
}
