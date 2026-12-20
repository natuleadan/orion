//! Logical-call execution for the outbound client: breaker
//! admission, bounded attempts, and descriptor sending (see `super`).

use std::collections::BTreeMap;

use orion_contracts::{CancellationToken, DomainError, ErrorKind, OperationCall, OperationOutput};
use orion_resilience::{
    RetryContext, RetryPolicy, RetryPredicateFn, RetrySignal, transport_kinds_predicate,
};

use super::{host_now_ms, sleep_or_cancelled, verb_method_class, OutboundCallOutcome, OutboundHttpClient};
use crate::client::ClientTarget;
use crate::request_descriptor::{OutboundVerb, RequestDescriptor};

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
        let predicate = predicate.unwrap_or_else(transport_kinds_predicate);
        let mut verb = verb_arg;
        let method_class = verb_method_class(verb);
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
        let mut attempt: u32 = 0;
        loop {
            match self.send_guarded(effective_call, verb).await {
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
                    let context = RetryContext { signal: RetrySignal::Transport(error.kind()), method_class };
                    let retryable = predicate.should_retry(&context);
                    let entropy = now_ms ^ u64::from(attempt).wrapping_mul(0x9E37_79B9_7F4A_7C15);
                    let delay = if retryable {
                        retry.and_then(|p| p.delay_for_attempt_with_entropy(attempt, entropy))
                    } else {
                        None
                    };
                    if let Some(ms) = delay {
                        attempt = attempt.saturating_add(1);
                        if sleep_or_cancelled(ms, cancel).await {
                            self.record_breaker(OutboundCallOutcome::ClientError, now_ms);
                            return Err(DomainError::new(ErrorKind::Cancelled, "OUTBOUND_CANCELLED", "outbound call cancelled between attempts"));
                        }
                    } else {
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
        tokio::task::spawn_blocking(move || -> Result<(u16, Vec<u8>), DomainError> {
            let exchange = client.exchange_once_pinned(&url, &verb_token, &payload, &headers_vec, 4 * 1024 * 1024, 10_000)?;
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
            Ok((exchange.status, exchange.body))
        })
        .await
        .map_err(|_join| {
            DomainError::new(ErrorKind::Unavailable, "FACADE_HTTP_JOIN", "outbound worker failed")
        })?
    }
}
