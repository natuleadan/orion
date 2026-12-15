//! `GrpcClient` endpoint selection, deadlines, and status recording.

use orion_resilience::{CallOutcome, TripGate, EndpointOutcome, PairChoiceBalancer};

use crate::discovery_watch::MethodTimeouts;
use crate::status::GrpcStatus;
use crate::stream::GrpcClient;

impl GrpcClient {
 /// Configures per-method call timeouts consulted by [`Self::deadline_ms`].
    #[must_use]
    pub fn with_method_timeouts(mut self, timeouts: MethodTimeouts) -> Self {
        self.method_timeouts = Some(timeouts);
        self
    }
 /// Enables pair-choice endpoint selection seeded from the current endpoints.
    #[must_use]
    pub fn with_pair_choice_balancer(mut self, seed: u64) -> Self {
        self.balancer = Some(PairChoiceBalancer::new(self.endpoints.clone(), seed));
        self
    }
 /// Returns the absolute deadline for `method` at `now_ms`, when timeouts are configured.
    #[must_use]
    pub fn deadline_ms(&self, method: &str, now_ms: u64) -> Option<u64> {
        let budget = self.method_timeouts.as_ref().map(|table| table.timeout_for(method))?;
        if budget == 0 {
            return None;
        }
        now_ms.checked_add(budget)
    }
 /// Picks the next endpoint via the pair-choice balancer (or the first endpoint when disabled).
    pub fn pick_endpoint(&mut self, now_ms: u64) -> Option<(usize, String)> {
        if let Some(balancer) = self.balancer.as_mut() {
            return balancer.pick(now_ms);
        }
        self.endpoints.first().map(|endpoint| (0, endpoint.clone()))
    }
 /// Picks the next endpoint in strict round-robin order when the balancer is enabled.
    pub fn pick_endpoint_round_robin(&mut self) -> Option<(usize, String)> {
        if let Some(balancer) = self.balancer.as_mut() {
            return balancer.pick_round_robin();
        }
        self.endpoints.first().map(|endpoint| (0, endpoint.clone()))
    }
 /// Records a completed call against the balancer slot picked earlier.
    pub fn complete_endpoint(&mut self, idx: usize, now_ms: u64, elapsed_ms: u64, outcome: EndpointOutcome) {
        if let Some(balancer) = self.balancer.as_mut() {
            balancer.complete(idx, now_ms, elapsed_ms, outcome);
        }
    }

 /// Updates active endpoints, ignoring empty updates to prevent outage.
    pub fn update_endpoints(&mut self, next: Vec<String>) {
        if !next.is_empty() {
            if let Some(balancer) = self.balancer.as_mut() {
                balancer.set_endpoints(next.clone());
            }
            self.endpoints = next;
        }
    }
 /// Returns currently active endpoints.
    pub fn endpoints(&self) -> &[String] {
        &self.endpoints
    }
 /// Returns `true` if the connection exceeded `MaxConnectionIdle` and should recycle.
    pub const fn is_idle_expired(&self, now_ms: u64) -> bool {
        self.max_connection_idle_ms > 0
            && now_ms.saturating_sub(self.last_activity_ms) >= self.max_connection_idle_ms
    }
 /// Refreshes the last-activity timestamp after outbound carrier traffic.
    ///
    /// The timestamp never moves backwards, so a non-monotonic clock cannot
    /// reopen an already expired idle window.
    pub fn touch(&mut self, now_ms: u64) {
        self.last_activity_ms = self.last_activity_ms.max(now_ms);
    }
 /// Checks whether a call to `method` (e.g. `"/orion.v1.Auth/Verify"`) is allowed at `now_ms`.
 ///
 /// # Errors
 ///
 /// Returns [`GrpcStatus::Unavailable`] if the per-method breaker is open.
    pub fn allow_method(&mut self, method: &str, now_ms: u64) -> Result<(), GrpcStatus> {
        self.touch(now_ms);
        let cb = self
            .breakers
            .entry(String::from(method))
            .or_insert_with(|| TripGate::new(self.failure_threshold, self.cooldown_ms));
        cb.allow(now_ms, None).map_err(|_e| GrpcStatus::Unavailable)
    }
 /// Records the outcome for `method` (`4xx` client errors never trip breaker).
    pub fn record_status(&mut self, method: &str, status: GrpcStatus, now_ms: u64) {
        let cb = self
            .breakers
            .entry(String::from(method))
            .or_insert_with(|| TripGate::new(self.failure_threshold, self.cooldown_ms));
        let outcome = if status == GrpcStatus::Ok {
            CallOutcome::Success
        } else if status.is_client_error() {
            CallOutcome::ClientError
        } else {
            CallOutcome::ServerFailure
        };
        cb.record_outcome(outcome, now_ms, None);
    
}
}
