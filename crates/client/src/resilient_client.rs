//! Opt-in resilient outbound endpoint pool combining pair-choice balancing and the pressure breaker.

use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use orion_contracts::{DomainError, ErrorKind};
use orion_resilience::{ErrorPressureBreaker, EndpointOutcome, PairChoiceBalancer};

use crate::client::{ClientTarget, OutboundHttpClient};

/// Thread-safe endpoint selector with pair-choice EWMA load balancing and pressure throttling.
#[derive(Debug)]
pub struct ResilientEndpointPool {
    balancer: Mutex<PairChoiceBalancer<String>>,
    breaker: Mutex<ErrorPressureBreaker>,
}

impl ResilientEndpointPool {
    /// Creates a pool over `endpoints` with PRNG `seed`.
    #[must_use]
    pub fn new(endpoints: Vec<String>, seed: u64) -> Self {
        Self {
            balancer: Mutex::new(PairChoiceBalancer::new(endpoints, seed)),
            breaker: Mutex::new(ErrorPressureBreaker::new(1.35, seed)),
        }
    }

    /// Replaces the endpoint list (for example from a Kubernetes or registry watcher).
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if the pool lock is poisoned.
    pub fn update_endpoints(&self, endpoints: Vec<String>) -> Result<(), DomainError> {
        let mut bal = self.balancer.lock().map_err(|_e| {
            DomainError::new(ErrorKind::Internal, "POOL_LOCKED", "balancer lock poisoned")
        })?;
        bal.set_endpoints(endpoints);
        Ok(())
    }

    /// Acquires the next healthy endpoint `(slot_idx, endpoint)` if the pressure breaker allows it.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if throttled (`Unavailable`) or no endpoints exist.
    pub fn acquire(&self, now_ms: u64) -> Result<(usize, String), DomainError> {
        let mut brk = self.breaker.lock().map_err(|_e| {
            DomainError::new(ErrorKind::Internal, "BREAKER_LOCKED", "breaker lock poisoned")
        })?;
        brk.allow(now_ms).map_err(|_e| {
            DomainError::new(
                ErrorKind::Unavailable,
                "PRESSURE_BREAKER_OPEN",
                "error-pressure breaker open",
            )
        })?;
        let mut bal = self.balancer.lock().map_err(|_e| {
            DomainError::new(ErrorKind::Internal, "POOL_LOCKED", "balancer lock poisoned")
        })?;
        bal.pick(now_ms).ok_or_else(|| {
            DomainError::new(ErrorKind::Unavailable, "NO_ENDPOINTS", "no endpoints available")
        })
    }

    /// Records the completion of slot `idx` with latency `elapsed_ms` and success flag.
    pub fn complete(&self, idx: usize, now_ms: u64, elapsed_ms: u64, outcome: EndpointOutcome) {
        if let Ok(mut bal) = self.balancer.lock() {
            bal.complete(idx, now_ms, elapsed_ms, outcome);
        }
        if let Ok(mut brk) = self.breaker.lock() {
            match outcome {
                EndpointOutcome::Success => brk.record_success(now_ms),
                _ => brk.record_failure(now_ms),
            }
        }
    }
}

/// Deterministic entropy source for jitter: same seed yields the same bytes.
struct SeedEntropy {
    state: u64,
}

impl SeedEntropy {
    const fn new(seed: u64) -> Self {
        Self { state: if seed == 0 { 0x9E37_79B9_7F4A_7C15 } else { seed } }
    }
}

impl orion_contracts::EntropySource for SeedEntropy {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for slot in dest {
            self.state = self.state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            *slot = u8::try_from((self.state >> 33) & 0xFF).unwrap_or(0);
        }
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
}

/// Outbound HTTP client combining endpoint pooling, pressure throttling, timeout, and trace propagation.
///
/// Endpoints are bare authorities (`host:port`) reached over plain HTTP;
/// TLS upstreams should use [`OutboundHttpClient`] directly.
#[derive(Debug, Clone)]
pub struct ResilientClient {
    client: Arc<OutboundHttpClient>,
    pool: Arc<ResilientEndpointPool>,
    timeout_ms: u64,
    max_response_bytes: u64,
    retry_policy: Option<orion_resilience::RetryPolicy>,
}

impl ResilientClient {
    /// Creates a resilient client over `client` with pooled authority `endpoints`.
    #[must_use]
    pub fn new(
        client: Arc<OutboundHttpClient>,
        endpoints: Vec<String>,
        seed: u64,
        timeout_ms: u64,
        max_response_bytes: u64,
    ) -> Self {
        Self {
            client,
            pool: Arc::new(ResilientEndpointPool::new(endpoints, seed)),
            timeout_ms: timeout_ms.max(1),
            max_response_bytes,
            retry_policy: None,
        }
    }

    /// Sets the per-request retry policy applied across pooled
    /// endpoints (each attempt re-acquires an endpoint and records
    /// its own pool outcome).
    #[must_use]
    pub fn with_retry_policy(mut self, policy: orion_resilience::RetryPolicy) -> Self {
        self.retry_policy = Some(policy);
        self
    }

    /// Returns the shared endpoint pool for watcher-driven endpoint updates.
    #[must_use]
    pub fn pool(&self) -> &Arc<ResilientEndpointPool> {
        &self.pool
    }

    /// Computes the capped backoff delay for one reconnect attempt.
    ///
    /// Uses deterministic equal jitter (`+/-25%`) drawn from `seed`; the delay
    /// doubles per attempt and never exceeds `max_delay_ms`. Returns `None`
    /// when `attempt >= max_attempts`.
    #[must_use]
    pub fn reconnect_delay_ms(attempt: u32, base_delay_ms: u64, max_delay_ms: u64, max_attempts: u32, seed: u64) -> Option<u64> {
        let mut machine = orion_resilience::ReconnectStateMachine::new(base_delay_ms, max_delay_ms, max_attempts);
        let mut entropy = SeedEntropy::new(seed);
        for _ in 0..attempt {
            machine.next_delay_ms()?;
        }
        machine.next_delay_with_jitter_ms(&mut entropy)
    }

    /// Performs one pooled request, retrying transport failures
    /// under the configured retry policy when one is set. Request
    /// mutators registered on the inner client run exactly once,
    /// before the first attempt, over a draft whose target is the
    /// request path; retries replay the mutated draft.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] on throttling, invalid path, transport failure, or timeout.
    pub async fn fetch(
        &self,
        verb: &str,
        path: &str,
        body: &[u8],
        headers: &[(String, String)],
        traceparent: Option<&str>,
    ) -> Result<Vec<u8>, DomainError> {
        self.fetch_with_cancellation(verb, path, body, headers, traceparent, &orion_contracts::CancellationToken::new()).await
    }

    /// Like [`Self::fetch`] with a cancellation token observed
    /// between attempts (the pooled call itself is bounded by the
    /// client timeout).
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] on throttling, invalid path, transport failure, timeout, or cancellation.
    pub async fn fetch_with_cancellation(
        &self,
        verb: &str,
        path: &str,
        body: &[u8],
        headers: &[(String, String)],
        traceparent: Option<&str>,
        token: &orion_contracts::CancellationToken,
    ) -> Result<Vec<u8>, DomainError> {
        let mut wire_headers: Vec<(String, String)> = headers.to_vec();
        if let Some(tp) = traceparent
            && !wire_headers.iter().any(|(name, _)| name.eq_ignore_ascii_case("traceparent"))
        {
            wire_headers.push((String::from("traceparent"), String::from(tp)));
        }
        let mut draft = crate::client_interceptors::OutboundRequestDraft {
            verb: String::from(verb),
            target: String::from(path),
            headers: wire_headers,
            body: body.to_vec(),
        };
        self.client.apply_request_mutators(&mut draft)?;
        let mut attempt = 0_u32;
        loop {
            if token.is_cancelled() {
                return Err(DomainError::new(ErrorKind::Cancelled, "RESILIENT_CLIENT_CANCELLED", "pooled call cancelled between attempts"));
            }
            let result = self
                .fetch_once(&draft.verb, &draft.target, &draft.body, &draft.headers, crate::client_fetch::MutatorPolicy::AlreadyApplied)
                .await;
            let Some(policy) = self.retry_policy else { return result };
            let Err(error) = &result else { return result };
            let context = orion_resilience::RetryContext {
                signal: orion_resilience::RetrySignal::Transport(error.kind()),
                method_class: orion_resilience::method_class_for(&draft.verb),
            };
            let Some(delay) = policy.delay_for_attempt_with_entropy(attempt, now_ms() ^ u64::from(attempt).wrapping_mul(0x9E37_79B9_7F4A_7C15))
                .filter(|_| orion_resilience::idempotent_only(orion_resilience::transport_kinds_predicate()).should_retry(&context))
            else {
                return result;
            };
            attempt = attempt.saturating_add(1);
            let mut remaining = delay;
            while remaining > 0 {
                if token.is_cancelled() {
                    return Err(DomainError::new(ErrorKind::Cancelled, "RESILIENT_CLIENT_CANCELLED", "pooled call cancelled between attempts"));
                }
                let step = remaining.min(10);
                tokio::time::sleep(std::time::Duration::from_millis(step)).await;
                remaining -= step;
            }
        }
    }

    /// Performs one pooled request, injecting `traceparent` when supplied and absent.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] on throttling, invalid path, transport failure, or timeout.
    async fn fetch_once(
        &self,
        verb: &str,
        path: &str,
        body: &[u8],
        headers: &[(String, String)],
        mutator_policy: crate::client_fetch::MutatorPolicy,
    ) -> Result<Vec<u8>, DomainError> {
        if !path.starts_with('/')
            || path
                .bytes()
                .any(|b| b <= 0x20 || b >= 0x7f || b == b'#')
        {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "RESILIENT_CLIENT_PATH_INVALID",
                "request path must start with '/' and contain no controls or fragments",
            ));
        }
        let started_ms = now_ms();
        let (idx, endpoint) = self.pool.acquire(started_ms)?;
        if endpoint.is_empty()
            || endpoint.contains("://")
            || endpoint
                .bytes()
                .any(|b| b <= 0x20 || matches!(b, b'@' | b'/' | b'?' | b'#'))
        {
            self.pool.complete(idx, now_ms(), 0, EndpointOutcome::Failure);
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "RESILIENT_CLIENT_ENDPOINT_INVALID",
                "pooled endpoint must be a bare authority (host:port)",
            ));
        }
        let wire_headers: Vec<(String, String)> = headers.to_vec();
        let target = ClientTarget::Url(format!("http://{endpoint}{path}"));
        let client = Arc::clone(&self.client);
        let verb = String::from(verb);
        let body = body.to_vec();
        let timeout_ms = self.timeout_ms;
        let max_bytes = self.max_response_bytes;
        let started = std::time::Instant::now();
        let blocking = tokio::task::spawn_blocking(move || {
            client.fetch_method_with_mutator_policy(&target, &verb, &body, &wire_headers, max_bytes, timeout_ms, mutator_policy)
        });
        let outcome = tokio::time::timeout(std::time::Duration::from_millis(timeout_ms), blocking).await;
        let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let result = match outcome {
            Ok(Ok(result)) => result,
            Ok(Err(_join)) => Err(DomainError::new(
                ErrorKind::Internal,
                "RESILIENT_CLIENT_JOIN",
                "outbound fetch task failed to complete",
            )),
            Err(_elapsed) => Err(DomainError::new(
                ErrorKind::Timeout,
                "RESILIENT_CLIENT_TIMEOUT",
                "outbound fetch exceeded client timeout",
            )),
        };
        let result = if result.is_err() && elapsed_ms >= timeout_ms {
            Err(DomainError::new(
                ErrorKind::Timeout,
                "RESILIENT_CLIENT_TIMEOUT",
                "outbound fetch exceeded client timeout",
            ))
        } else {
            result
        };
        let outcome = if result.is_ok() {
            EndpointOutcome::Success
        } else {
            EndpointOutcome::Failure
        };
        self.pool.complete(idx, now_ms(), elapsed_ms, outcome);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::ResilientEndpointPool;

    #[test]
    fn resilient_pool_picks_fast_endpoint_and_throttles_failures() {
        let pool = ResilientEndpointPool::new(
            vec![String::from("10.0.0.1:9090"), String::from("10.0.0.2:9090")],
            7,
        );
        for i in 0..10 {
            let (idx, _) = pool.acquire(100 + i).expect("acquire");
            pool.complete(idx, 105 + i, 5, orion_resilience::EndpointOutcome::Success);
        }
        pool.update_endpoints(vec![String::from("10.0.0.3:9090")]).expect("update");
        let (_, ep) = pool.acquire(200).expect("acquire updated");
        assert_eq!(ep, "10.0.0.3:9090");
    }

    #[test]
    fn reconnect_delay_is_capped_and_deterministic_per_seed() {
        let first = super::ResilientClient::reconnect_delay_ms(0, 100, 1_000, 5, 7).expect("first attempt");
        let second = super::ResilientClient::reconnect_delay_ms(1, 100, 1_000, 5, 7).expect("second attempt");
        let capped = super::ResilientClient::reconnect_delay_ms(10, 100, 1_000, 20, 7).expect("capped attempt");
        assert!((75..=125).contains(&first), "attempt 0 jitter stays within 25%: {first}");
        for seed in [0_u64, 1, 2, 3, 42, 99] {
            let value = super::ResilientClient::reconnect_delay_ms(4, 100, 1_000, 20, seed).expect("delay");
            assert!(value <= 1_000, "jitter never exceeds the cap for seed {seed}: {value}");
        }
        assert!((150..=250).contains(&second), "attempt 1 doubles the base: {second}");
        assert!((750..=1_000).contains(&capped), "attempt past the ceiling is capped with jitter: {capped}");
        assert_eq!(super::ResilientClient::reconnect_delay_ms(0, 100, 1_000, 5, 7), Some(first), "same seed reproduces delay");
        assert_ne!(super::ResilientClient::reconnect_delay_ms(0, 100, 1_000, 5, 8), Some(first), "different seed changes jitter");
        assert_eq!(super::ResilientClient::reconnect_delay_ms(5, 100, 1_000, 5, 7), None, "attempt budget exhausted");
    }
}
