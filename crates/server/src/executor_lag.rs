//! Tokio executor event-loop lag monitor, shedder integration, and health probe.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use orion_contracts::{
    BoxFuture, CancellationToken, DomainError, HealthProbe, PoolHealth, PoolHealthState,
};

/// Lock-free Tokio executor wakeup-lag monitor (`AtomicU64` microseconds).
#[derive(Debug, Default)]
pub struct ExecutorLagMonitor {
    last: AtomicU64,
    ewma: AtomicU64,
    peak: AtomicU64,
}

impl ExecutorLagMonitor {
    /// Creates an idle [`ExecutorLagMonitor`] (all gauges initialized to `0`).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            last: AtomicU64::new(0),
            ewma: AtomicU64::new(0),
            peak: AtomicU64::new(0),
        }
    }

    /// Spawns a background sampling task ticking every `sample_interval` (floor 5ms)
    /// until `cancel` fires.
    #[must_use]
    pub fn spawn(sample_interval: Duration, cancel: CancellationToken) -> Arc<Self> {
        let interval = sample_interval.max(Duration::from_millis(5));
        let monitor = Arc::new(Self::new());
        let bg = Arc::clone(&monitor);
        tokio::spawn(async move {
            loop {
                let expected = Instant::now() + interval;
                tokio::select! {
                    () = tokio::time::sleep(interval) => {
                        let overshoot = Instant::now().saturating_duration_since(expected);
                        let lag_us = u64::try_from(overshoot.as_micros()).unwrap_or(u64::MAX);
                        bg.record_sample_us(lag_us);
                    }
                    () = cancel.wait() => break,
                }
            }
        });
        monitor
    }

    /// Records a single measured wakeup-lag sample in microseconds (also usable in tests).
    pub fn record_sample_us(&self, lag_us: u64) {
        self.last.store(lag_us, Ordering::Relaxed);
        let prev = self.ewma.load(Ordering::Relaxed);
        let next_ewma = if prev == 0 {
            lag_us
        } else {
            prev.saturating_mul(3).saturating_add(lag_us) / 4
        };
        self.ewma.store(next_ewma, Ordering::Relaxed);
        let _ = self.peak.fetch_max(lag_us, Ordering::Relaxed);
    }

    /// Most recent measured lag in microseconds.
    #[must_use]
    pub fn last_lag_us(&self) -> u64 {
        self.last.load(Ordering::Relaxed)
    }

    /// Exponentially weighted moving average lag in microseconds.
    #[must_use]
    pub fn ewma_lag_us(&self) -> u64 {
        self.ewma.load(Ordering::Relaxed)
    }

    /// Peak observed lag in microseconds since start.
    #[must_use]
    pub fn peak_lag_us(&self) -> u64 {
        self.peak.load(Ordering::Relaxed)
    }

    /// Converts current EWMA lag into a `0..=1000` pressure reading relative to `max_lag_ms`.
    #[must_use]
    pub fn pressure_milli(&self, max_lag_ms: u64) -> u32 {
        let cap_us = max_lag_ms.max(1).saturating_mul(1_000);
        let ewma = self.ewma_lag_us();
        let scaled = ewma.saturating_mul(1_000) / cap_us;
        u32::try_from(scaled.min(1_000)).unwrap_or(1_000)
    }
}

/// [`HealthProbe`] reporting Tokio executor lag against `degraded_ms` / `saturated_ms` bounds.
#[derive(Debug, Clone)]
pub struct ExecutorLagIndicator {
    name: &'static str,
    monitor: Arc<ExecutorLagMonitor>,
    degraded_us: u64,
    saturated_us: u64,
}

impl ExecutorLagIndicator {
    /// Creates an executor-lag health indicator (`saturated_ms` clamped to `>= degraded_ms`).
    #[must_use]
    pub fn new(
        name: &'static str,
        monitor: Arc<ExecutorLagMonitor>,
        degraded_ms: u64,
        saturated_ms: u64,
    ) -> Self {
        let deg = degraded_ms.max(1);
        let sat = saturated_ms.max(deg);
        Self {
            name,
            monitor,
            degraded_us: deg.saturating_mul(1_000),
            saturated_us: sat.saturating_mul(1_000),
        }
    }
    /// Returns the indicator name.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        self.name
    }
}

impl HealthProbe for ExecutorLagIndicator {
    fn health(&self) -> BoxFuture<'_, Result<PoolHealth, DomainError>> {
        let ewma = self.monitor.ewma_lag_us();
        let state = if ewma >= self.saturated_us {
            PoolHealthState::Saturated
        } else if ewma >= self.degraded_us {
            PoolHealthState::Degraded
        } else {
            PoolHealthState::Healthy
        };
        let pct = u8::try_from(ewma.saturating_mul(100) / self.saturated_us.max(1)).unwrap_or(100).min(100);
        Box::pin(async move {
            Ok(PoolHealth {
                state,
                utilization_pct: pct,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{ExecutorLagIndicator, ExecutorLagMonitor};
    use orion_contracts::{HealthProbe, PoolHealthState};
    use std::sync::Arc;

    #[test]
    fn lag_monitor_updates_ewma_pressure_and_health_verdict() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
        rt.block_on(async {
            let mon = Arc::new(ExecutorLagMonitor::new());
            let probe = ExecutorLagIndicator::new("tokio_lag", Arc::clone(&mon), 20, 100);
            assert_eq!(probe.health().await.expect("h1").state, PoolHealthState::Healthy);
            assert_eq!(mon.pressure_milli(100), 0);

            mon.record_sample_us(50_000);
            assert_eq!(mon.ewma_lag_us(), 50_000);
            assert_eq!(mon.pressure_milli(100), 500);
            assert_eq!(probe.health().await.expect("h2").state, PoolHealthState::Degraded);

            mon.record_sample_us(300_000);
            assert_eq!(mon.peak_lag_us(), 300_000);
            assert_eq!(probe.health().await.expect("h3").state, PoolHealthState::Saturated);
        });
    }
}
