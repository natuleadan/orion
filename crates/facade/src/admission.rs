//! Orthogonal admission control and provider health reporting.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;

use orion_contracts::{
    BoxFuture, DomainError, ErrorKind, HealthProbe, PoolHealth, PoolHealthState,
};

/// Guards one accepted socket and releases the slot on drop.
#[derive(Debug)]
pub struct ConnectionGuard {
    owner: Arc<AdmissionCounters>,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.owner.connections.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Guards one in-flight request and releases the slot on drop.
#[derive(Debug)]
pub struct RequestGuard {
    owner: Arc<AdmissionCounters>,
}

impl Drop for RequestGuard {
    fn drop(&mut self) {
        self.owner.requests.fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Debug, Default)]
struct AdmissionCounters {
    connections: AtomicUsize,
    requests: AtomicUsize,
}

/// Independent limits for TCP sockets and in-flight HTTP requests.
#[derive(Debug, Clone)]
pub struct ConnectionAdmission {
    counters: Arc<AdmissionCounters>,
    max_connections: usize,
    max_concurrent_requests: usize,
}

impl ConnectionAdmission {
    /// Creates an admission controller with both limits.
    pub fn new(max_connections: usize, max_concurrent_requests: usize) -> Self {
        Self {
            counters: Arc::new(AdmissionCounters {
                connections: AtomicUsize::new(0),
                requests: AtomicUsize::new(0),
            }),
            max_connections,
            max_concurrent_requests,
        }
    }

    /// Reserves a socket slot.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`Unavailable`) when the socket ceiling is reached.
    pub fn accept(&self) -> Result<ConnectionGuard, DomainError> {
        let current = self.counters.connections.fetch_add(1, Ordering::AcqRel);
        if current >= self.max_connections {
            self.counters.connections.fetch_sub(1, Ordering::AcqRel);
            return Err(denied("ADMISSION_CONNECTION_LIMIT", "socket limit reached"));
        }
        Ok(ConnectionGuard {
            owner: Arc::clone(&self.counters),
        })
    }

    /// Reserves an in-flight request slot.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`Unavailable`) when the request ceiling is reached.
    pub fn start_request(&self) -> Result<RequestGuard, DomainError> {
        let current = self.counters.requests.fetch_add(1, Ordering::AcqRel);
        if current >= self.max_concurrent_requests {
            self.counters.requests.fetch_sub(1, Ordering::AcqRel);
            return Err(denied("ADMISSION_REQUEST_LIMIT", "request limit reached"));
        }
        Ok(RequestGuard {
            owner: Arc::clone(&self.counters),
        })
    }

    /// Returns accepted sockets currently held.
    pub fn active_connections(&self) -> usize {
        self.counters.connections.load(Ordering::Acquire)
    }

    /// Returns in-flight requests currently held.
    pub fn active_requests(&self) -> usize {
        self.counters.requests.load(Ordering::Acquire)
    }
}

/// Rolling health counters for an external provider or pool.
#[derive(Debug, Default)]
pub struct ProviderVitals {
    constructs: AtomicU64,
    errors: AtomicU64,
    last_error: Mutex<Option<String>>,
}

impl ProviderVitals {
    /// Creates empty health counters.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records a successful provider construction.
    pub fn record_construct(&self) {
        self.constructs.fetch_add(1, Ordering::AcqRel);
    }

    /// Records a provider failure with a redacted reason.
    pub fn record_error(&self, reason: impl Into<String>) {
        self.errors.fetch_add(1, Ordering::AcqRel);
        if let Ok(mut guard) = self.last_error.lock() {
            *guard = Some(reason.into());
        }
    }

    /// Returns the number of recorded failures.
    pub fn recorded_failures(&self) -> u64 {
        self.errors.load(Ordering::Acquire)
    }

    /// Returns the last failure reason, if any.
    pub fn last_error(&self) -> Option<String> {
        self.last_error
            .lock()
            .ok()
            .and_then(|guard| guard.clone())
    }
}

impl HealthProbe for ProviderVitals {
    fn health(&self) -> BoxFuture<'_, Result<PoolHealth, DomainError>> {
        Box::pin(async move {
            let constructs = self.constructs.load(Ordering::Acquire);
            let errors = self.errors.load(Ordering::Acquire);
            if constructs == 0 {
                return Ok(PoolHealth {
                    state: PoolHealthState::Healthy,
                    utilization_pct: 0,
                });
            }
            let pct = u8::try_from(errors.saturating_mul(100) / constructs).unwrap_or(100);
            let state = match pct {
                0..=9 => PoolHealthState::Healthy,
                10..=49 => PoolHealthState::Degraded,
                _ => PoolHealthState::Saturated,
            };
            Ok(PoolHealth {
                state,
                utilization_pct: pct.min(100),
            })
        })
    }
}

fn denied(code: &'static str, message: &'static str) -> DomainError {
    DomainError::new(ErrorKind::Unavailable, code, message)
}
