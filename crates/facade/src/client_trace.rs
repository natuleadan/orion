//! Outbound trace propagation and network-free breaker gating.

#[path = "client_execute.rs"]
mod execute_impl;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, DomainError, ErrorKind, OperationCall, OperationOutput,
    OutboundHttpPort, TraceContext,
};
use orion_resilience::RetryMethodClass;

use super::OutboundHttpClient;
use crate::client_fetch::{valid_header_name, valid_header_value};
use crate::request_descriptor::OutboundVerb;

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

/// Outbound breaker backed by the canonical resilience circuit breaker.
///
/// Threshold, cooldown and half-open semantics live in the canonical
/// `TripGate`; this type only adapts its rejection to the facade
/// domain error and its state to [`OutboundBreakerState`].
#[derive(Debug, Clone)]
pub struct OutboundBreaker {
    inner: orion_resilience::TripGate,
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
        Self { inner: orion_resilience::TripGate::new(threshold, cooldown_ms) }
    }

    /// Returns the current state.
    #[must_use]
    pub const fn state(&self) -> OutboundBreakerState {
        match self.inner.state() {
            orion_resilience::TripPhase::Closed => OutboundBreakerState::Closed,
            orion_resilience::TripPhase::Open => OutboundBreakerState::Open,
            orion_resilience::TripPhase::ProbingTrip => OutboundBreakerState::ProbingTrip,
        }
    }

    /// Opens the circuit at `now_ms` without any transport call.
    pub fn open(&mut self, now_ms: u64) {
        self.inner.open(now_ms, None);
    }

    /// Checks whether a call is permitted at `now_ms`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`Unavailable`) while the circuit is open.
    pub fn allow(&mut self, now_ms: u64) -> Result<(), DomainError> {
        self.inner.allow(now_ms, None).map_err(|_rejection| {
            DomainError::new(
                ErrorKind::Unavailable,
                "FACADE_BREAKER_OPEN",
                "outbound breaker is open",
            )
        })
    }

    /// Records the outcome of one call at `now_ms`.
    pub(crate) fn record_outcome(&mut self, outcome: OutboundCallOutcome, now_ms: u64) {
        let outcome = match outcome {
            OutboundCallOutcome::Success => orion_resilience::CallOutcome::Success,
            OutboundCallOutcome::ClientError => orion_resilience::CallOutcome::ClientError,
            OutboundCallOutcome::ServerFailure => orion_resilience::CallOutcome::ServerFailure,
        };
        self.inner.record_outcome(outcome, now_ms, None);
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

static OUTBOUND_SEQ: AtomicU64 = AtomicU64::new(1);

fn next_outbound_request_id() -> String {
    let seq = OUTBOUND_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0_u128, |d| d.as_nanos());
    let low = u64::try_from(nanos & u128::from(u64::MAX)).unwrap_or(0);
    let mut bytes = [0_u8; 16];
    let first = (seq.wrapping_mul(0x9e37_79b9_7f4a_7c15)) ^ low;
    let second = ((seq.wrapping_add(1)).wrapping_mul(0xbf58_476d_1ce4_e5b9)) ^ low.rotate_left(17);
    bytes[..8].copy_from_slice(&first.to_le_bytes());
    bytes[8..].copy_from_slice(&second.to_le_bytes());
    if bytes == [0_u8; 16] {
        bytes[15] = 1;
    }
    format!("orion-{}", hex_encode(&bytes))
}

fn child_span(trace_id: &[u8; 16], parent_span_id: [u8; 8], request_id: &str, salt: u64) -> [u8; 8] {
    let mut span = [0_u8; 8];
    let bytes = [request_id.as_bytes(), &trace_id[..], &salt.to_le_bytes()].concat();
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let word = hash ^ (hash >> 33);
    span.copy_from_slice(&word.to_le_bytes()[..8]);
    if span == parent_span_id {
        span[0] ^= 1;
    }
    if span == [0_u8; 8] {
        span[7] = 1;
    }
    span
}


impl OutboundHttpClient {
    /// Sets fallback parent trace context for calls carrying none.
    ///
    /// A call's own metadata `traceparent`/`tracestate` always wins;
    /// the configured values only fill the gap, and the tracestate is
    /// forwarded only when it parses as valid W3C tracestate.
    #[must_use]
    pub fn with_parent_traceparent(mut self, traceparent: Option<String>, tracestate: Option<String>) -> Self {
        self.parent_traceparent = traceparent;
        self.parent_tracestate = tracestate;
        self
    }

    /// Sets the fallback W3C `baggage` forwarded when a call carries none.
    ///
    /// The value is forwarded only when it parses as valid W3C baggage;
    /// a call's own metadata `baggage` always wins over the fallback.
    #[must_use]
    pub fn with_parent_baggage(mut self, baggage: Option<String>) -> Self {
        self.parent_baggage = baggage;
        self
    }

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

    /// Derives a deterministic child W3C `traceparent`, preserving the sampled flag.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`InvalidInput`) if the parent or request id is
    /// malformed or contains header-injection bytes.
    pub fn child_traceparent(parent: &str, request_id: &str) -> Result<String, DomainError> {
        Self::child_traceparent_salted(parent, request_id, 0)
    }

    /// Derives a distinct per-hop child W3C `traceparent` when multiple calls share `request_id`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`InvalidInput`) if `parent` or `request_id` is invalid.
    pub fn next_child_traceparent(parent: &str, request_id: &str) -> Result<String, DomainError> {
        let salt = OUTBOUND_SEQ.fetch_add(1, Ordering::Relaxed);
        Self::child_traceparent_salted(parent, request_id, salt)
    }

    fn child_traceparent_salted(parent: &str, request_id: &str, salt: u64) -> Result<String, DomainError> {
        if !valid_header_value(request_id) {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "FACADE_REQUEST_ID_INVALID",
                "outbound request id is not a safe header value",
            ));
        }
        let (context, flags) = TraceContext::parse_traceparent_flags(parent).ok_or_else(|| {
            DomainError::new(
                ErrorKind::InvalidInput,
                "FACADE_TRACEPARENT_INVALID",
                "outbound traceparent is invalid",
            )
        })?;
        let span = child_span(&context.trace_id, context.span_id, request_id, salt);
        let out_flags = if (flags & 0x01) != 0 { "01" } else { "00" };
        Ok(format!(
            "00-{}-{}-{out_flags}",
            hex_encode(&context.trace_id),
            hex_encode(&span)
        ))
    }

    /// Builds outbound headers carrying the child trace, request id,
    /// and producer-declared metadata headers.
    ///
    /// Producer metadata merges into wire headers except reserved
    /// keys (`method`, `spki-pin`, `host`, `content-length`,
    /// `connection`, `transfer-encoding`, `traceparent`,
    /// `x-request-id`), which are owned by the transport; declared
    /// values (including `content-type` and auth headers) pass through
    /// after name/value validation.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`InvalidInput`) for an unsafe header
    /// name or value, including an unsafe `x-request-id` whether or
    /// not a traceparent is present.
    pub fn outbound_headers(&self, call: &OperationCall) -> Result<BTreeMap<String, String>, DomainError> {
        const RESERVED: &[&str] = &[
            "method",
            "spki-pin",
            "host",
            "content-length",
            "connection",
            "transfer-encoding",
            "traceparent",
            "tracestate",
            "baggage",
            "x-request-id",
        ];
        let explicit_id = call.metadata.get("x-request-id");
        let request_id = explicit_id.map_or_else(
            next_outbound_request_id,
            std::clone::Clone::clone,
        );
        if !valid_header_value(&request_id) {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "FACADE_REQUEST_ID_INVALID",
                "outbound request id is not a safe header value",
            ));
        }
        let mut headers = BTreeMap::new();
        headers.insert(String::from("x-request-id"), request_id.clone());
        let parent = call.metadata.get("traceparent").or(self.parent_traceparent.as_ref());
        if let Some(parent) = parent {
            let child = if explicit_id.is_some() {
                Self::child_traceparent(parent, &request_id)?
            } else {
                Self::next_child_traceparent(parent, &request_id)?
            };
            headers.insert(String::from("traceparent"), child);
            let tracestate = call.metadata.get("tracestate").or(self.parent_tracestate.as_ref());
            if let Some(tracestate) = tracestate
                && TraceContext::parse_tracestate(tracestate).is_some()
                && valid_header_value(tracestate)
            {
                headers.insert(String::from("tracestate"), tracestate.clone());
            }
        }
        let baggage = call.metadata.get("baggage").or(self.parent_baggage.as_ref());
        if let Some(baggage) = baggage
            && TraceContext::parse_baggage(baggage).is_some()
            && valid_header_value(baggage)
        {
            headers.insert(String::from("baggage"), baggage.clone());
        }
        for (name, value) in &call.metadata {
            if RESERVED.iter().any(|reserved| name.eq_ignore_ascii_case(reserved)) {
                continue;
            }
            if !valid_header_name(name) || !valid_header_value(value) {
                return Err(DomainError::new(
                    ErrorKind::InvalidInput,
                    "FACADE_HEADER_INVALID",
                    "outbound header is not a safe header value",
                ));
            }
            headers.insert(name.clone(), value.clone());
        }
        Ok(headers)
    }
}

impl OutboundHttpPort for OutboundHttpClient {
    fn send<'a>(
        &'a self,
        ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        let cancel = ctx.cancellation().child();
        Box::pin(async move {
            let declared = call
                .metadata
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("method"))
                .map(|(_, value)| value.as_str());
            let verb = match declared {
                Some(declared) => OutboundVerb::parse(declared)?,
                None => OutboundVerb::Get,
            };
            self.execute(&call, verb, None, None, Some(&cancel)).await
        })
    }
}

impl OutboundHttpClient {
    fn record_breaker(&self, outcome: OutboundCallOutcome, now_ms: u64) {
        let mut breaker = self.breaker.lock().expect("outbound breaker lock poisoned");
        breaker.record_outcome(outcome, now_ms);
    }

}

/// Maps an outbound verb to its retry idempotency class.
fn verb_method_class(verb: OutboundVerb) -> RetryMethodClass {
    use crate::request_descriptor::OutboundVerb as Verb;
    match verb {
        Verb::Get | Verb::Head | Verb::Options | Verb::Query | Verb::Put | Verb::Delete => RetryMethodClass::Idempotent,
        Verb::Post | Verb::Patch => RetryMethodClass::NonIdempotent,
    }
}

/// Sleeps in slices of at most 10 ms so a cancellation token is
/// observed between attempts. Returns `true` when cancelled.
async fn sleep_or_cancelled(ms: u64, cancel: Option<&CancellationToken>) -> bool {
    let mut remaining = ms;
    while remaining > 0 {
        if cancel.is_some_and(CancellationToken::is_cancelled) {
            return true;
        }
        let step = remaining.min(10);
        tokio::time::sleep(Duration::from_millis(step)).await;
        remaining -= step;
    }
    cancel.is_some_and(CancellationToken::is_cancelled)
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn half_open_trial_failure_reopens_after_forced_open() {
        let mut breaker = OutboundBreaker::new(3, 1_000);
        breaker.open(100);
        assert_eq!(breaker.state(), OutboundBreakerState::Open);
        assert_eq!(breaker.allow(1_100), Ok(()), "cooldown elapsed: half-open trial");
        assert_eq!(breaker.state(), OutboundBreakerState::ProbingTrip);
        breaker.record_outcome(OutboundCallOutcome::ServerFailure, 1_150);
        assert_eq!(breaker.state(), OutboundBreakerState::Open, "trial failure reopens at once");
        assert_eq!(breaker.allow(1_200).unwrap_err().code(), "FACADE_BREAKER_OPEN");
    }

}
