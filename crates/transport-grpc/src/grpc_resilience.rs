//! Opt-in circuit breaking, load shedding, and metrics for gRPC dispatch.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use orion_contracts::DomainError;
use orion_contracts::metrics_registry::InstrumentCatalog;
use orion_resilience::{ErrorPressureBreaker, PressureShedder, ShedDecision};

use crate::status::GrpcStatus;

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

/// Maps a transport [`DomainError`] back to its gRPC status for accounting.
pub(crate) fn status_from_domain_error(error: &DomainError) -> GrpcStatus {
    match error.code() {
        "GRPC_UNAVAILABLE" => GrpcStatus::Unavailable,
        "GRPC_DEADLINE_EXCEEDED" => GrpcStatus::DeadlineExceeded,
        "GRPC_INVALID_ARGUMENT" => GrpcStatus::InvalidArgument,
        "GRPC_RESOURCE_EXHAUSTED" => GrpcStatus::ResourceExhausted,
        "GRPC_UNIMPLEMENTED" => GrpcStatus::Unimplemented,
        "GRPC_CANCELLED" => GrpcStatus::Cancelled,
        "GRPC_INTERNAL" => GrpcStatus::Internal,
        _ => match error.kind() {
            orion_contracts::ErrorKind::Timeout => GrpcStatus::DeadlineExceeded,
            orion_contracts::ErrorKind::Unavailable => GrpcStatus::Unavailable,
            orion_contracts::ErrorKind::Internal => GrpcStatus::Internal,
            _ => GrpcStatus::Unknown,
        },
    }
}

/// Maximum number of per-method breakers retained (new operations beyond the
/// cap are admitted without breaker state instead of growing without bound).
pub const MAX_GRPC_BREAKERS: usize = 4_096;

/// Shared resilience state for gRPC dispatch: per-method error-pressure breakers,
/// an optional pressure shedder, and optional Prometheus-style counters.
/// Everything is counter-only bookkeeping until a caller opts in.
///
/// Recording happens once per dispatch hop: sharing one instance between a
/// `TypedGrpcClient` and the in-process `TypedGrpcRegistry` behind it
/// records both hops separately, so loopback counting should use one
/// instance per side (or attach resilience to only one side).
pub struct GrpcResilience {
    max_breakers: usize,
    breakers: Mutex<BTreeMap<String, ErrorPressureBreaker>>,
    seed: u64,
    breaker_threshold: f64,
    shedder: Option<Arc<Mutex<PressureShedder>>>,
    cpu_sampler: Option<Arc<dyn Fn() -> u32 + Send + Sync>>,
    metrics: Option<Arc<InstrumentCatalog>>,
}

impl core::fmt::Debug for GrpcResilience {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GrpcResilience")
            .field("shedder", &self.shedder.is_some())
            .field("metrics", &self.metrics.is_some())
            .finish_non_exhaustive()
    }
}

impl GrpcResilience {
    /// Creates resilience state with per-method error-pressure breakers only.
    #[must_use]
    pub fn new(seed: u64) -> Self {
        Self {
            max_breakers: MAX_GRPC_BREAKERS,
            breakers: Mutex::new(BTreeMap::new()),
            seed,
            breaker_threshold: 1.5,
            shedder: None,
            cpu_sampler: None,
            metrics: None,
        }
    }

    /// Creates resilience state retaining at most `max_breakers` per-method breakers.
    #[must_use]
    pub fn new_with_capacity(seed: u64, max_breakers: usize) -> Self { Self::new(seed).with_max_breakers(max_breakers) }

    /// Sets the per-method breaker retention cap (minimum 1).
    #[must_use]
    pub fn with_max_breakers(mut self, max_breakers: usize) -> Self { self.max_breakers = max_breakers.max(1); self }

    /// Sets the error-pressure breaker failure threshold (finite values above zero;
    /// other values are ignored). Recording skips silently when a lock is
    /// poisoned so accounting never fails a call that already completed.
    #[must_use]
    pub fn with_breaker_threshold(mut self, threshold: f64) -> Self {
        if threshold.is_finite() && threshold > 0.0 {
            self.breaker_threshold = threshold;
        }
        self
    }

    /// Attaches a pressure shedder driven by `cpu_sampler` (thousandths).
    #[must_use]
    pub fn with_shedder(
        mut self,
        shedder: Arc<Mutex<PressureShedder>>,
        cpu_sampler: Arc<dyn Fn() -> u32 + Send + Sync>,
    ) -> Self {
        self.shedder = Some(shedder);
        self.cpu_sampler = Some(cpu_sampler);
        self
    }

    /// Attaches a metrics registry recording `orion_grpc_requests_total`.
    #[must_use]
    pub fn with_metrics(mut self, registry: Arc<InstrumentCatalog>) -> Self {
        self.metrics = Some(registry);
        self
    }

    /// Admits one call: breaker first, then the shedder when configured.
    ///
    /// Every admitted call must be accounted exactly once via [`Self::record`].
    ///
    /// # Errors
    ///
    /// Returns [`GrpcStatus::Unavailable`] when the breaker drops the call and
    /// [`GrpcStatus::ResourceExhausted`] when the shedder rejects it.
    pub fn admit(&self, operation: &str, now_ms: u64) -> Result<(), GrpcStatus> {
        {
            let mut breakers = self.breakers.lock().map_err(|_poison| GrpcStatus::Internal)?;
            let seed = self.seed ^ fnv1a(operation.as_bytes());
            let threshold = self.breaker_threshold;
            let at_cap = breakers.len() >= self.max_breakers;
            match breakers.get_mut(operation) {
                Some(breaker) => {
                    breaker.allow(now_ms).map_err(|_err| GrpcStatus::Unavailable)?;
                }
                None if at_cap => {
                    // Cap reached: admit without retaining new breaker state.
                }
                None => {
                    let mut breaker = ErrorPressureBreaker::new(threshold, seed);
                    breaker.allow(now_ms).map_err(|_err| GrpcStatus::Unavailable)?;
                    breakers.insert(String::from(operation), breaker);
                }
            }
        }
        if let (Some(shedder), Some(cpu_sampler)) = (&self.shedder, &self.cpu_sampler)
            && let Ok(mut guard) = shedder.lock()
            && guard.allow(now_ms, cpu_sampler()) == ShedDecision::Shed
        {
            return Err(GrpcStatus::ResourceExhausted);
        }
        Ok(())
    }

    /// Records the outcome of an admitted call for breaker, shedder, and metrics.
    pub fn record(&self, operation: &str, status: GrpcStatus, now_ms: u64, elapsed_ms: u64) {
        if let Ok(mut breakers) = self.breakers.lock()
            && let Some(breaker) = breakers.get_mut(operation)
        {
            match status {
                GrpcStatus::Ok => breaker.record_success(now_ms),
                _ if status.is_client_error() => {}
                _ => breaker.record_failure(now_ms),
            }
        }
        if let Some(shedder) = &self.shedder
            && let Ok(mut guard) = shedder.lock()
        {
            if status == GrpcStatus::Ok {
                guard.record_pass(now_ms, elapsed_ms);
            } else if !status.is_client_error() {
                guard.record_fail();
            }
        }
        if let Some(registry) = &self.metrics
            && let Ok(counter) = registry.counter_labeled(
                "orion_grpc_requests_total",
                "Total gRPC requests",
                &[("method", operation), ("code", &status.as_u8().to_string())],
            )
        {
            counter.inc();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::GrpcResilience;
    use crate::status::GrpcStatus;

    #[test]
    fn breaker_eventually_drops_failing_method_and_shedder_caps_hot_cpu() {
        let resilience = GrpcResilience::new(7);
        let mut dropped = false;
        for tick in 0..40_u64 {
            let now = 10_000 + tick * 10;
            if resilience.admit("/svc/Method", now).is_err() {
                dropped = true;
                break;
            }
            resilience.record("/svc/Method", GrpcStatus::Internal, now, 5);
        }
        assert!(dropped, "error-pressure breaker must drop after sustained failures");

        let shedder = Arc::new(std::sync::Mutex::new(
            orion_resilience::PressureShedder::new(900),
        ));
        let guarded =
            GrpcResilience::new(7).with_shedder(shedder, Arc::new(|| 950));
        // Seed passes so the shedder learns capacity, then hold calls open
        // until in-flight load exceeds it; one completion lifts the flight
        // average and the next hot admission must shed.
        for now in 0..5_u64 {
            guarded.admit("/svc/Method", now).expect("seed admitted");
            guarded.record("/svc/Method", GrpcStatus::Ok, now, 1);
        }
        for now in 5..13_u64 {
            guarded.admit("/svc/Method", now).expect("held admitted below capacity");
        }
        guarded.record("/svc/Method", GrpcStatus::Ok, 13, 1);
        assert_eq!(
            guarded.admit("/svc/Method", 14),
            Err(GrpcStatus::ResourceExhausted),
            "hot CPU over capacity must shed"
        );
    }
}
