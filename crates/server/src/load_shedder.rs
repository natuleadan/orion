//! Pressure load-shedding gate consulted before dispatch (opt-in).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use orion_contracts::{DomainError, ErrorKind};
use orion_resilience::{PressureShedder, ShedDecision};

use crate::route_policies::RoutePolicies;

/// CPU sampler returning usage in thousandths (`0..=1000`).
pub type CpuSampler = Arc<dyn Fn() -> u32 + Send + Sync>;

/// Memory pressure sampler returning usage in thousandths (`0..=1000`).
pub type MemorySampler = Arc<dyn Fn() -> u32 + Send + Sync>;

/// Request priority for shedder admission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ShedPriority {
    /// Regular traffic subject to the normal CPU threshold.
    Normal,
    /// Marked traffic admitted against a higher CPU threshold.
    High,
}

/// Thread-safe pressure shedder with a pluggable CPU sampler and optional
/// memory-pressure ceiling (for example from a cgroup monitor).
pub struct PressureShedderGate {
    inner: Mutex<PressureShedder>,
    base_threshold_milli: u32,
    cpu_milli: CpuSampler,
    memory_ceiling: Option<(u32, MemorySampler)>,
    lag_ceiling: Option<(u32, u64, Arc<crate::executor_lag::ExecutorLagMonitor>)>,
    memory_sheds: AtomicU64,
    cpu_sheds: AtomicU64,
    lag_sheds: AtomicU64,
}

impl core::fmt::Debug for PressureShedderGate {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PressureShedderGate").finish_non_exhaustive()
    }
}

impl PressureShedderGate {
    /// Creates a gate shedding at `cpu_threshold_milli` (clamped by the shedder).
    #[must_use]
    pub fn new(cpu_threshold_milli: u32, cpu_milli: CpuSampler) -> Self {
        Self {
            inner: Mutex::new(PressureShedder::new(cpu_threshold_milli)),
            base_threshold_milli: cpu_threshold_milli.clamp(100, 1_000),
            cpu_milli,
            memory_ceiling: None,
            lag_ceiling: None,
            memory_sheds: AtomicU64::new(0),
            cpu_sheds: AtomicU64::new(0),
            lag_sheds: AtomicU64::new(0),
        }
    }

    /// Number of requests shed specifically due to memory pressure.
    #[must_use]
    pub fn memory_shed_count(&self) -> u64 {
        self.memory_sheds.load(Ordering::Relaxed)
    }

    /// Number of requests shed specifically due to CPU/latency pressure.
    #[must_use]
    pub fn cpu_shed_count(&self) -> u64 {
        self.cpu_sheds.load(Ordering::Relaxed)
    }

    /// Number of requests shed specifically due to Tokio executor event-loop lag.
    #[must_use]
    pub fn lag_shed_count(&self) -> u64 {
        self.lag_sheds.load(Ordering::Relaxed)
    }

    /// Wires an opt-in [`crate::executor_lag::ExecutorLagMonitor`] into this shedder,
    /// shedding traffic with `503 LOAD_SHEDDED` when lag pressure reaches `lag_threshold_milli`.
    #[must_use]
    pub fn with_executor_lag_pressure(
        mut self,
        lag_threshold_milli: u32,
        max_lag_ms: u64,
        monitor: Arc<crate::executor_lag::ExecutorLagMonitor>,
    ) -> Self {
        self.lag_ceiling = Some((lag_threshold_milli.clamp(100, 1_000), max_lag_ms.max(1), monitor));
        self
    }

    /// Configures an opt-in memory-pressure ceiling (`100..=1000` thousandths).
    /// When memory pressure reaches the threshold for the request priority lane,
    /// the gate sheds traffic even if CPU is idle.
    #[must_use]
    pub fn with_memory_pressure(
        mut self,
        memory_threshold_milli: u32,
        memory_milli: MemorySampler,
    ) -> Self {
        self.memory_ceiling = Some((memory_threshold_milli.clamp(100, 1_000), memory_milli));
        self
    }

    /// Wires an opt-in [`orion_runtime::CgroupMemoryMonitor`] directly into
    /// this shedder (fail-open `0` on transient read failure).
    #[must_use]
    pub fn with_cgroup_memory_pressure(
        self,
        memory_threshold_milli: u32,
        monitor: Arc<orion_runtime::CgroupMemoryMonitor>,
    ) -> Self {
        self.with_memory_pressure(
            memory_threshold_milli,
            Arc::new(move || monitor.try_pressure_milli().unwrap_or(0)),
        )
    }

    /// Admits one request at `now_ms`, or fails with `503` (`LOAD_SHEDDED`).
    ///
    /// # Errors
    /// Returns [`DomainError`] when the shedder rejects the request or its lock is poisoned.
    pub fn admit(self: &Arc<Self>, now_ms: u64) -> Result<LoadShedPermit, DomainError> {
        self.admit_priority(now_ms, ShedPriority::Normal)
    }

    /// Admits one request at `now_ms` under the given priority lane.
    ///
    /// # Errors
    /// Returns [`DomainError`] when the lane sheds the request or its lock is poisoned.
    pub fn admit_priority(
        self: &Arc<Self>,
        now_ms: u64,
        priority: ShedPriority,
    ) -> Result<LoadShedPermit, DomainError> {
        if let Some((mem_base, sampler)) = &self.memory_ceiling {
            let mem_threshold = match priority {
                ShedPriority::High => mem_base.saturating_add(100).min(1_000),
                _ => *mem_base,
            };
            if sampler() >= mem_threshold {
                self.memory_sheds.fetch_add(1, Ordering::Relaxed);
                return Err(DomainError::new(
                    ErrorKind::Unavailable,
                    "LOAD_SHEDDED",
                    "node memory pressure: request shed before dispatch",
                ));
            }
        }
        if let Some((lag_base, max_lag_ms, monitor)) = &self.lag_ceiling {
            let lag_threshold = match priority {
                ShedPriority::High => lag_base.saturating_add(100).min(1_000),
                _ => *lag_base,
            };
            if monitor.pressure_milli(*max_lag_ms) >= lag_threshold {
                self.lag_sheds.fetch_add(1, Ordering::Relaxed);
                return Err(DomainError::new(
                    ErrorKind::Unavailable,
                    "LOAD_SHEDDED",
                    "executor lag pressure: request shed before dispatch",
                ));
            }
        }
        let cpu_milli = (self.cpu_milli)();
        let threshold = match priority {
            ShedPriority::High => self.base_threshold_milli.saturating_add(100).min(1_000),
            _ => self.base_threshold_milli,
        };
        let mut guard = self.inner.lock().map_err(|_poison| locked_error())?;
        if guard.allow_with_threshold(now_ms, cpu_milli, threshold) == ShedDecision::Allow {
            Ok(LoadShedPermit {
                gate: Arc::clone(self),
                completed: false,
            })
        } else {
            self.cpu_sheds.fetch_add(1, Ordering::Relaxed);
            Err(DomainError::new(
                ErrorKind::Unavailable,
                "LOAD_SHEDDED",
                "node overloaded: request shed before dispatch",
            ))
        }
    }

    fn record_pass(&self, now_ms: u64, rt_ms: u64) -> Result<(), DomainError> {
        let mut guard = self.inner.lock().map_err(|_poison| locked_error())?;
        guard.record_pass(now_ms, rt_ms);
        Ok(())
    }

    fn record_fail(&self) -> Result<(), DomainError> {
        let mut guard = self.inner.lock().map_err(|_poison| locked_error())?;
        guard.record_fail();
        Ok(())
    }
}

fn locked_error() -> DomainError {
    DomainError::new(
        ErrorKind::Internal,
        "LOAD_SHEDDER_LOCKED",
        "load shedder lock poisoned",
    )
}

/// In-flight admission token; dropping it without [`Self::complete`] records a failure.
#[derive(Debug)]
pub struct LoadShedPermit {
    gate: Arc<PressureShedderGate>,
    completed: bool,
}

impl LoadShedPermit {
    /// Records a successful completion with latency `rt_ms` at `now_ms`.
    ///
    /// # Errors
    /// Returns [`DomainError`] when the shedder lock is poisoned.
    pub fn complete(mut self, now_ms: u64, rt_ms: u64) -> Result<(), DomainError> {
        self.completed = true;
        self.gate.record_pass(now_ms, rt_ms)
    }
}

impl Drop for LoadShedPermit {
    fn drop(&mut self) {
        if !self.completed {
            let _ = self.gate.record_fail();
        }
    }
}

/// Admits through the gate registered in `policies`, when one is configured.
///
/// Probe paths are exempt: shedding a liveness probe would kill a live pod.
pub(crate) fn admit_policies(
    policies: &RoutePolicies,
    now_ms: u64,
    path: &str,
    headers: &std::collections::BTreeMap<String, String>,
    peer: std::net::SocketAddr,
) -> Result<Option<LoadShedPermit>, DomainError> {
    if crate::http_probe::is_probe_path(path) {
        return Ok(None);
    }
    // The priority header is self-declared by clients, so it is honored only
    // when the direct peer is a configured trusted proxy; direct clients are
    // always admitted on the normal lane.
    let cidrs = crate::proxy_trust::trusted_cidrs(policies);
    let trusted_peer = crate::proxy_trust::is_trusted_proxy(peer.ip(), &cidrs);
    let priority = if trusted_peer
        && headers
            .get("x-orion-priority")
            .is_some_and(|value| value.trim().eq_ignore_ascii_case("high"))
    {
        ShedPriority::High
    } else {
        ShedPriority::Normal
    };
    match policies.load_shedder.clone() {
        Some(gate) => gate.admit_priority(now_ms, priority).map(Some),
        None => Ok(None),
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
}

/// Completes a permit as a pass only for non-5xx outcomes; others drop as failures.
pub(crate) fn complete_permit(permit: Option<LoadShedPermit>, status: u16, rt_ms: u64) {
    if let Some(permit) = permit
        && status < 500
    {
        let _ = permit.complete(now_ms(), rt_ms);
    }
}

/// Extracts the HTTP status from a dispatch result for permit accounting.
#[cfg(feature = "resilience")]
pub(crate) fn outcome_status(result: &crate::http_dispatch::DispatchResult) -> u16 {
    match result {
        Ok((status, _, _)) => *status,
        Err(error) => error.kind().http_status(),
    }
}

/// Parses the aggregate `cpu` line of `/proc/stat` into `(idle+iowait, total)` jiffies.
#[cfg(target_os = "linux")]
fn parse_proc_stat_cpu(line: &str) -> Option<(u64, u64)> {
    let mut fields = line.split_whitespace();
    if fields.next()? != "cpu" {
        return None;
    }
    let mut values = [0_u64; 8];
    for slot in &mut values {
        *slot = fields.next()?.parse().ok()?;
    }
    let idle = values[3].saturating_add(values[4]);
    let total: u64 = values.iter().sum();
    Some((idle, total))
}

#[cfg(target_os = "linux")]
fn cpu_milli_between(prev: (u64, u64), cur: (u64, u64)) -> u32 {
    let total_delta = cur.1.saturating_sub(prev.1);
    if total_delta == 0 {
        return 0;
    }
    let idle_delta = cur.0.saturating_sub(prev.0);
    let busy = total_delta.saturating_sub(idle_delta);
    u32::try_from(busy.saturating_mul(1_000) / total_delta)
        .unwrap_or(1_000)
        .min(1_000)
}

/// Samples whole-system CPU usage in thousandths from `/proc/stat` (Linux);
/// other platforms report `0`, which never sheds on CPU alone.
#[must_use]
pub fn system_cpu_sampler() -> CpuSampler {
    #[cfg(target_os = "linux")]
    {
        let state: Arc<Mutex<Option<(u64, u64)>>> = Arc::new(Mutex::new(None));
        Arc::new(move || {
            let Ok(text) = std::fs::read_to_string("/proc/stat") else {
                return 0;
            };
            let Some(first) = text.lines().next() else {
                return 0;
            };
            let Some(current) = parse_proc_stat_cpu(first) else {
                return 0;
            };
            let Ok(mut guard) = state.lock() else {
                return 0;
            };
            let previous = guard.replace(current);
            previous.map_or(0, |prev| cpu_milli_between(prev, current))
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        Arc::new(|| 0)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::PressureShedderGate;

    #[test]
    fn permit_drop_records_failure_and_complete_records_pass() {
        let gate = Arc::new(PressureShedderGate::new(900, Arc::new(|| 950)));
        let mut held = Vec::new();
        for _ in 0..30 {
            match gate.admit(200) {
                Ok(permit) => held.push(permit),
                Err(_) => break,
            }
        }
        assert_eq!(held.len(), 30, "no completions yet, so nothing sheds while EWMA is zero");
        let mut completed = 0;
        while held.len() > 15 {
            held.pop().expect("held permit").complete(210, 5).expect("complete");
            completed += 1;
        }
        assert_eq!(completed, 15);
        let shed = gate.admit(220);
        let err = shed.expect_err("hot CPU above capacity must shed");
        assert_eq!(err.code(), "LOAD_SHEDDED");
        drop(held);
    }

    #[test]
    fn memory_pressure_sheds_normal_before_high_priority() {
        let gate = Arc::new(
            PressureShedderGate::new(900, Arc::new(|| 100))
                .with_memory_pressure(800, Arc::new(|| 850)),
        );
        let normal = gate.admit_priority(100, super::ShedPriority::Normal);
        assert_eq!(normal.expect_err("normal traffic must shed at 850 >= 800").code(), "LOAD_SHEDDED");
        let high = gate.admit_priority(100, super::ShedPriority::High);
        assert!(high.is_ok(), "high-priority lane gets +100 headroom (900)");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn proc_stat_parsing_and_milli_math() {
        let parsed = super::parse_proc_stat_cpu("cpu  100 0 100 800 0 0 0 0").expect("parse");
        assert_eq!(parsed, (800, 1000));
        assert_eq!(super::cpu_milli_between((800, 1000), (900, 1200)), 500);
        assert_eq!(super::cpu_milli_between((800, 1000), (800, 1000)), 0);
        assert!(super::parse_proc_stat_cpu("cpu0 1 2 3").is_none());
    }
}
