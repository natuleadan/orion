//! Outbound trace propagation and network-free breaker gating.

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use orion_contracts::{
    BoxFuture, CallContext, CorrelationId, DomainError, ErrorKind, OperationCall, OperationOutput,
    OutboundHttpPort, TraceContext,
};

use super::{ClientTarget, OutboundHttpClient};

/// State of the outbound breaker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OutboundBreakerState {
    /// Calls are allowed.
    Closed,
    /// Calls fail fast without transport.
    Open,
    /// One trial call is allowed.
    ProbingTrip,
}

/// Outcome fed back to the outbound breaker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub(crate) enum OutboundCallOutcome {
    /// Successful transport call.
    Success,
    /// Client-side rejection that must not trip the breaker.
    ClientError,
    /// Transport or server failure.
    ServerFailure,
}

/// Deterministic breaker driven by explicit millisecond timestamps.
#[derive(Debug, Clone, Copy)]
pub struct OutboundBreaker {
    state: OutboundBreakerState,
    threshold: u32,
    cooldown_ms: u64,
    failures: u32,
    opened_at_ms: u64,
}

impl Default for OutboundBreaker {
    fn default() -> Self {
        Self::new(3, 60_000)
    }
}

impl OutboundBreaker {
    /// Creates a breaker with a failure threshold and cooldown.
    #[must_use]
    pub const fn new(threshold: u32, cooldown_ms: u64) -> Self {
        Self {
            state: OutboundBreakerState::Closed,
            threshold,
            cooldown_ms,
            failures: 0,
            opened_at_ms: 0,
        }
    }

    /// Returns the current state.
    #[must_use]
    pub const fn state(&self) -> OutboundBreakerState {
        self.state
    }

    /// Opens the circuit at `now_ms` without any transport call.
    pub fn open(&mut self, now_ms: u64) {
        self.state = OutboundBreakerState::Open;
        self.opened_at_ms = now_ms;
    }

    /// Checks whether a call is permitted at `now_ms`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`Unavailable`) while the circuit is open.
    pub fn allow(&mut self, now_ms: u64) -> Result<(), DomainError> {
        if self.state == OutboundBreakerState::Open {
            if now_ms.saturating_sub(self.opened_at_ms) >= self.cooldown_ms {
                self.state = OutboundBreakerState::ProbingTrip;
                return Ok(());
            }
            return Err(DomainError::new(
                ErrorKind::Unavailable,
                "FACADE_BREAKER_OPEN",
                "outbound breaker is open",
            ));
        }
        Ok(())
    }

    /// Records the outcome of one call at `now_ms`.
    pub(crate) fn record_outcome(&mut self, outcome: OutboundCallOutcome, now_ms: u64) {
        match outcome {
            OutboundCallOutcome::Success => {
                self.failures = 0;
                self.state = OutboundBreakerState::Closed;
            }
            OutboundCallOutcome::ClientError => {}
            OutboundCallOutcome::ServerFailure => {
                self.failures = self.failures.saturating_add(1);
                if self.failures >= self.threshold {
                    self.open(now_ms);
                }
            }
        }
    }
}

fn host_now_ms() -> u64 {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    u64::try_from(millis).unwrap_or(u64::MAX)
}

const HEX: &[u8; 16] = b"0123456789abcdef";

fn hex_encode(bytes: &[u8]) -> String {
    let mut encoded = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        encoded.push(char::from(HEX[usize::from(byte >> 4)]));
        encoded.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    encoded
}

fn child_span(trace_id: &[u8; 16], request_id: &str) -> [u8; 8] {
    let mut span = [0_u8; 8];
    let bytes = [request_id.as_bytes(), &trace_id[..]].concat();
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let word = hash ^ (hash >> 33);
    span.copy_from_slice(&word.to_le_bytes()[..8]);
    if span == [0_u8; 8] {
        span[7] = 1;
    }
    span
}

fn valid_header_value(value: &str) -> bool {
    !value.is_empty()
        && value == value.trim()
        && value.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
}

impl OutboundHttpClient {
    /// Replaces the breaker used by the outbound port.
    #[must_use]
    pub fn with_breaker(mut self, breaker: OutboundBreaker) -> Self {
        self.breaker = std::sync::Arc::new(std::sync::Mutex::new(breaker));
        self
    }

    /// Forces the circuit open so all later calls fail without transport.
    ///
    /// # Panics
    ///
    /// Panics if the breaker lock is poisoned.
    pub fn open_breaker(&self) {
        let mut breaker = self.breaker.lock().expect("outbound breaker lock poisoned");
        breaker.open(host_now_ms());
    }

    /// Returns the current circuit state.
    ///
    /// # Panics
    ///
    /// Panics if the breaker lock is poisoned.
    #[must_use]
    pub fn breaker_state(&self) -> OutboundBreakerState {
        self.breaker
            .lock()
            .expect("outbound breaker lock poisoned")
            .state()
    }

    /// Derives a W3C child `traceparent` from a validated parent header.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`InvalidInput`) if the parent or request id is
    /// malformed or contains header-injection bytes.
    pub fn child_traceparent(parent: &str, request_id: &str) -> Result<String, DomainError> {
        if !valid_header_value(request_id) {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "FACADE_REQUEST_ID_INVALID",
                "outbound request id is not a safe header value",
            ));
        }
        let context = TraceContext::parse_traceparent(parent).ok_or_else(|| {
            DomainError::new(
                ErrorKind::InvalidInput,
                "FACADE_TRACEPARENT_INVALID",
                "outbound traceparent is invalid",
            )
        })?;
        let span = child_span(&context.trace_id, request_id);
        Ok(format!(
            "00-{}-{}-01",
            hex_encode(&context.trace_id),
            hex_encode(&span)
        ))
    }

    /// Builds outbound headers carrying the child trace and request id.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`InvalidInput`) for an unsafe header value.
    pub fn outbound_headers(&self, call: &OperationCall) -> Result<BTreeMap<String, String>, DomainError> {
        let request_id = call.metadata.get("x-request-id").map_or_else(
            || format!("orion-{}", hex_encode(CorrelationId::default().get().as_bytes())),
            std::clone::Clone::clone,
        );
        let mut headers = BTreeMap::new();
        headers.insert(String::from("x-request-id"), request_id.clone());
        if let Some(parent) = call.metadata.get("traceparent") {
            headers.insert(
                String::from("traceparent"),
                Self::child_traceparent(parent, &request_id)?,
            );
        }
        Ok(headers)
    }
}

impl OutboundHttpPort for OutboundHttpClient {
    fn send<'a>(
        &'a self,
        _ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            let now_ms = host_now_ms();
            {
                let mut breaker = self.breaker.lock().expect("outbound breaker lock poisoned");
                breaker.allow(now_ms)?;
            }
            let result = self.send_guarded(&call).await;
            match &result {
                Ok(_payload) => self.record_breaker(OutboundCallOutcome::Success, now_ms),
                Err(error) => {
                    let outcome = if error.kind() == ErrorKind::Unavailable
                        || error.kind() == ErrorKind::Timeout
                    {
                        OutboundCallOutcome::ServerFailure
                    } else {
                        OutboundCallOutcome::ClientError
                    };
                    self.record_breaker(outcome, now_ms);
                }
            }
            result.map(|payload| OperationOutput {
                status: 200,
                payload,
                metadata: BTreeMap::new(),
            })
        })
    }
}

impl OutboundHttpClient {
    fn record_breaker(&self, outcome: OutboundCallOutcome, now_ms: u64) {
        let mut breaker = self.breaker.lock().expect("outbound breaker lock poisoned");
        breaker.record_outcome(outcome, now_ms);
    }

    async fn send_guarded(&self, call: &OperationCall) -> Result<Vec<u8>, DomainError> {
        let headers = self.outbound_headers(call)?;
        let target = ClientTarget::Url(call.operation.clone());
        self.validate_target(&target)?;
        if let Some(pins) = &self.tls.spki_pins
            && let Some(presented) = call.metadata.get("spki-pin")
        {
            pins.verify_fingerprint(presented)?;
        }
        let payload = call.payload.clone();
        tokio::task::spawn_blocking(move || Self::fetch_blocking(&target, &payload, &headers))
            .await
            .map_err(|_join| {
                DomainError::new(ErrorKind::Unavailable, "FACADE_HTTP_JOIN", "outbound worker failed")
            })?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PARENT: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba9027b-01";

    fn call() -> OperationCall {
        let mut metadata = BTreeMap::new();
        metadata.insert(String::from("traceparent"), String::from(PARENT));
        metadata.insert(String::from("x-request-id"), String::from("req-42"));
        OperationCall {
            operation: String::from("http://example.test/resource"),
            payload: Vec::new(),
            metadata,
        }
    }

    #[test]
    fn child_traceparent_is_valid_stable_and_distinct() {
        let child = OutboundHttpClient::child_traceparent(PARENT, "req-42").expect("child");
        assert_ne!(child, PARENT, "child span differs from parent");
        assert_eq!(child, OutboundHttpClient::child_traceparent(PARENT, "req-42").expect("child"));
        assert_ne!(child, OutboundHttpClient::child_traceparent(PARENT, "req-43").expect("child"));
        let parsed = TraceContext::parse_traceparent(&child).expect("parse child");
        let parent = TraceContext::parse_traceparent(PARENT).expect("parse parent");
        assert_eq!(parsed.trace_id, parent.trace_id);
        assert_ne!(parsed.span_id, parent.span_id);
        assert!(OutboundHttpClient::child_traceparent(PARENT, "bad\nid").is_err());
        assert!(OutboundHttpClient::child_traceparent("00-junk", "req-42").is_err());
    }

    #[test]
    fn outbound_headers_carry_child_trace_and_request_id() {
        let client = OutboundHttpClient::new(
            orion_security::SsrfPolicy::default(),
            super::super::ClientTlsConfig::default(),
        );
        let headers = client.outbound_headers(&call()).expect("headers");
        assert_eq!(headers.get("x-request-id").map(String::as_str), Some("req-42"));
        assert_eq!(
            headers.get("traceparent").map(String::as_str),
            Some(OutboundHttpClient::child_traceparent(PARENT, "req-42").expect("child").as_str())
        );
        let mut unsafe_call = call();
        unsafe_call.metadata.insert(String::from("x-request-id"), String::from("req\r\nX: 1"));
        assert_eq!(
            client.outbound_headers(&unsafe_call).unwrap_err().code(),
            "FACADE_REQUEST_ID_INVALID"
        );
    }

    #[test]
    fn open_breaker_cuts_the_port_before_any_transport() {
        let client = OutboundHttpClient::new(
            orion_security::SsrfPolicy::default(),
            super::super::ClientTlsConfig::default(),
        );
        client.open_breaker();
        assert_eq!(client.breaker_state(), OutboundBreakerState::Open);
        let ctx = orion_contracts::CallContext::new(
            orion_contracts::TenantScope::Global,
            CorrelationId::default(),
            orion_contracts::CancellationToken::new(),
            orion_contracts::ReadConsistency::Primary,
            orion_contracts::ProjectionRole::Public,
        );
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("current-thread runtime");
        let error = rt.block_on(client.send(&ctx, call())).expect_err("breaker rejects");
        assert_eq!(error.code(), "FACADE_BREAKER_OPEN");
        assert!(client.audit_records().is_empty(), "no transport or SSRF work happened");
    }

    #[test]
    fn breaker_opens_after_configured_failures_and_closes_on_success() {
        let mut breaker = OutboundBreaker::new(2, 1_000);
        breaker.allow(10).expect("closed");
        breaker.record_outcome(OutboundCallOutcome::ClientError, 10);
        assert_eq!(breaker.state(), OutboundBreakerState::Closed);
        breaker.record_outcome(OutboundCallOutcome::ServerFailure, 20);
        breaker.record_outcome(OutboundCallOutcome::ServerFailure, 30);
        assert_eq!(breaker.state(), OutboundBreakerState::Open);
        assert_eq!(breaker.allow(40).unwrap_err().code(), "FACADE_BREAKER_OPEN");
        breaker.record_outcome(OutboundCallOutcome::Success, 50);
        assert_eq!(breaker.state(), OutboundBreakerState::Closed);
    }
}
