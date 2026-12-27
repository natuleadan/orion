//! Logical-call execution for the outbound client: breaker
//! admission, bounded attempts, and descriptor sending (see `super`).

use std::collections::BTreeMap;
use std::sync::Arc;

use orion_contracts::{CancellationToken, DomainError, ErrorKind, OperationCall, OperationOutput};
use orion_resilience::{
    RetryContext, RetryPolicy, RetryPredicateFn, RetrySignal, idempotent_only,
    server_status_predicate, transport_kinds_predicate,
};

use super::{host_now_ms, sleep_or_cancelled, verb_method_class, OutboundCallOutcome, OutboundHttpClient};
use crate::client::ClientTarget;
use crate::request_descriptor::{OutboundVerb, RequestDescriptor};

fn default_client_predicate() -> RetryPredicateFn {
    idempotent_only(Arc::new(|context: &RetryContext| {
        transport_kinds_predicate().should_retry(context)
            || server_status_predicate().should_retry(context)
    }))
}

impl OutboundHttpClient {
    /// Executes one logical outbound call: breaker admission, bounded
    /// attempts under the declared retry policy, and exactly one
    /// breaker outcome for the final result.
    ///
    /// # Errors
    ///
    /// Returns the breaker rejection, verb/target validation errors,
    /// or the final transport error after retries.
    pub(super) async fn execute(
        &self,
        call: &OperationCall,
        verb_arg: OutboundVerb,
        retry: Option<RetryPolicy>,
        predicate: Option<RetryPredicateFn>,
        cancel: Option<&CancellationToken>,
    ) -> Result<OperationOutput, DomainError> {
        let predicate = predicate.unwrap_or_else(default_client_predicate);
        let mut verb = verb_arg;
        let now_ms = host_now_ms();
        {
            let mut breaker = self.breaker.lock().expect("outbound breaker lock poisoned");
            breaker.allow(now_ms)?;
        }
        let owned_call: Option<OperationCall> = if self.has_request_mutators() {
            let draft_headers: Vec<(String, String)> = self.outbound_headers(call)?.into_iter().collect();
            let mut draft = crate::client_interceptors::OutboundRequestDraft {
                verb: verb.as_str().to_string(),
                target: call.operation.clone(),
                headers: draft_headers,
                body: call.payload.clone(),
            };
            match self.apply_request_mutators(&mut draft) {
                Ok(()) => {
                    let mut rewritten = call.clone();
                    rewritten.operation = draft.target;
                    rewritten.payload = draft.body;
                    rewritten.metadata.retain(|key, _| key.eq_ignore_ascii_case("method") || key.eq_ignore_ascii_case("spki-pin"));
                    for (name, value) in draft.headers {
                        rewritten.metadata.insert(name, value);
                    }
                    match OutboundVerb::parse(&draft.verb) {
                        Ok(parsed) => {
                            verb = parsed;
                            Some(rewritten)
                        }
                        Err(error) => {
                            self.record_breaker(OutboundCallOutcome::ClientError, now_ms);
                            return Err(error);
                        }
                    }
                }
                Err(error) => {
                    self.record_breaker(OutboundCallOutcome::ClientError, now_ms);
                    return Err(error);
                }
            }
        } else {
            None
        };
        let effective_call: &OperationCall = owned_call.as_ref().unwrap_or(call);
        let method_class = verb_method_class(verb);
        let mut attempt: u32 = 0;
        loop {
            let (signal, result) = match self.send_guarded(effective_call, verb).await {
                Ok((status, payload)) => (RetrySignal::Status(status), Ok((status, payload))),
                Err(error) => (RetrySignal::Transport(error.kind()), Err(error)),
            };
            let context = RetryContext { signal, method_class };
            let retryable = predicate.should_retry(&context);
            let entropy = now_ms ^ u64::from(attempt).wrapping_mul(0x9E37_79B9_7F4A_7C15);
            let delay = if retryable {
                retry.and_then(|policy| policy.delay_for_attempt_with_entropy(attempt, entropy))
            } else {
                None
            };
            if let Some(ms) = delay {
                attempt = attempt.saturating_add(1);
                if sleep_or_cancelled(ms, cancel).await {
                    self.record_breaker(OutboundCallOutcome::ClientError, now_ms);
                    return Err(DomainError::new(ErrorKind::Cancelled, "OUTBOUND_CANCELLED", "outbound call cancelled between attempts"));
                }
                continue;
            }
            match result {
                Ok((status, payload)) => {
                    let outcome = if status >= 400 {
                        OutboundCallOutcome::ClientError
                    } else {
                        OutboundCallOutcome::Success
                    };
                    self.record_breaker(outcome, now_ms);
                    return Ok(OperationOutput {
                        status,
                        payload,
                        metadata: BTreeMap::new(),
                    });
                }
                Err(error) => {
                    let outcome = if matches!(error.kind(), ErrorKind::Unavailable | ErrorKind::Timeout) {
                        OutboundCallOutcome::ServerFailure
                    } else {
                        OutboundCallOutcome::ClientError
                    };
                    self.record_breaker(outcome, now_ms);
                    return Err(error);
                }
            }
        }
    }

    /// Sends a typed request descriptor (verb, query, headers, body,
    /// declared retry policy) through breaker-gated transport.
    ///
    /// # Errors
    ///
    /// Returns breaker, validation, or final transport errors as in
    /// the `OutboundHttpPort` surface.
    pub async fn send_descriptor(
        &self,
        descriptor: &RequestDescriptor,
    ) -> Result<OperationOutput, DomainError> {
        self.execute(
            &descriptor.to_operation_call(),
            descriptor.verb(),
            descriptor.retry(),
            descriptor.retry_predicate(),
            None,
        )
        .await
    }

    async fn send_guarded(
        &self,
        call: &OperationCall,
        verb: OutboundVerb,
    ) -> Result<(u16, Vec<u8>), DomainError> {
        let headers = self.outbound_headers(call)?;
        let target = ClientTarget::Url(call.operation.clone());
        self.validate_target(&target)?;
        if let Some(pins) = &self.tls.spki_pins
            && let Some(presented) = call.metadata.get("spki-pin")
        {
            pins.verify_fingerprint(presented)?;
        }
        let payload = call.payload.clone();
        let verb_token = verb.as_str().to_string();
        let url = call.operation.clone();
        let headers_vec: Vec<(String, String)> = headers.into_iter().collect();
        let client = self.clone();
        let max_response_bytes = self.max_response_bytes;
        let timeout_ms = if self.defaults.default_timeout_ms > 0 { self.defaults.default_timeout_ms } else { 10_000 };
        tokio::task::spawn_blocking(move || -> Result<(u16, Vec<u8>), DomainError> {
            let exchange = client.pinned_exchange(&url, &verb_token, &payload, &headers_vec, max_response_bytes, timeout_ms, crate::client_fetch::MutatorPolicy::AlreadyApplied)?;
            if (300..400).contains(&exchange.status) {
                if let Some(location) = crate::client_fetch::exchange_header(&exchange.headers, "location")
                    && orion_security::HeaderSanitize::validate_location(location).is_err()
                {
                    return Err(DomainError::new(ErrorKind::Forbidden, "FACADE_LOCATION_UNSAFE", "outbound Location header rejected by sanitizer"));
                }
                return Err(DomainError::new(ErrorKind::Forbidden, "FACADE_REDIRECT_BLOCKED", "outbound redirect rejected by no-follow policy"));
            }
            if exchange.status >= 500 {
                return Err(DomainError::new(ErrorKind::Unavailable, "FACADE_HTTP_STATUS", "outbound response status is a server failure"));
            }
            if u64::try_from(exchange.body.len()).unwrap_or(u64::MAX) > max_response_bytes {
                return Err(DomainError::new(ErrorKind::InvalidInput, "FACADE_RESPONSE_TOO_LARGE", "outbound response exceeds cap"));
            }
            Ok((exchange.status, exchange.body))
        })
        .await
        .map_err(|_join| {
            DomainError::new(ErrorKind::Unavailable, "FACADE_HTTP_JOIN", "outbound worker failed")
        })?
    }
}
