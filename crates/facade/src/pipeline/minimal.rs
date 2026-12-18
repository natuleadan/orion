//! Minimal dispatch for an unconfigured pipeline.
//!
//! When nothing is configured the seven stages would only run their
//! empty-config branches, so the request goes straight to the invoker
//! after the checks that still bite without configuration: canonical
//! path validation, edge header validation and the pipeline body cap
//! when set. Any other configured piece (limiter, auth, guard,
//! idempotency, breaker, hooks, route table, CSRF cookie traffic on a
//! mutation, ...) keeps the full stage path.

use orion_contracts::{DomainError, ErrorKind, OperationOutput};
use orion_resilience::FailurePolicy;
use orion_runtime::PipelineStage;

use crate::pipeline_edge::validate_edge as validate_edge_request;

use super::{Pipeline, PipelineRequest};

impl Pipeline {
    /// Runs the request on the minimal path when eligible, else `None`.
    pub(super) async fn invoke_minimal(
        &mut self,
        req: &PipelineRequest<'_>,
        now_ms: u64,
    ) -> Option<Result<OperationOutput, DomainError>> {
        if !self.minimal_eligible(req) {
            return None;
        }
        if let Err(error) = orion_security::canonicalize_path(req.path()) {
            return Some(self.recover_pre_handler(req, None, now_ms, DomainError::from(error)).await);
        }
        self.stages.push(PipelineStage::Ingress);
        if let Err(error) = validate_edge_request(req, None, None) {
            return Some(self.recover_pre_handler(req, None, now_ms, error).await);
        }
        self.stages.extend([PipelineStage::Security, PipelineStage::Auth]);
        if let Some(cap) = self.max_body_bytes
            && Self::body_exceeds_cap(req, cap)
        {
            let error = DomainError::new(
                ErrorKind::PayloadTooLarge,
                "PAYLOAD_TOO_LARGE",
                "request body exceeds route limit",
            );
            return Some(self.recover_pre_handler(req, None, now_ms, error).await);
        }
        self.stages.extend([
            PipelineStage::AccessGate,
            PipelineStage::Resilience,
            PipelineStage::Handler,
            PipelineStage::Egress,
        ]);
        let outcome = match super::panic_guard::catch_future(|| {
            req.invoker().invoke(req.ctx(), req.call().clone())
        })
        .await
        {
            Ok(outcome) => outcome,
            Err(panic_error) => Err(panic_error),
        };
        match self.translate(outcome) {
            Ok(output) => Some(self.finish_output(req, None, output)),
            Err(error) => Some(self.finish_chained(None, error)),
        }
    }

    /// Mirrors the declared/actual cap check in `apply_pre_policies` for
    /// the pipeline-level cap (no route table on this path).
    fn body_exceeds_cap(req: &PipelineRequest<'_>, cap: u64) -> bool {
        let declared_over = req
            .headers()
            .get("content-length")
            .and_then(|len| len.parse::<u64>().ok())
            .is_some_and(|parsed| parsed > cap);
        let actual_over = u64::try_from(req.call().payload.len()).unwrap_or(u64::MAX) > cap;
        declared_over || actual_over
    }

    /// True only when every configured-behavior surface is at its default
    /// and CSRF verification would be a no-op for this request.
    ///
    /// Invariants for the fields not consulted here: `lifecycle_hooks`,
    /// `guard_denied_flag` and `subject_slot` are only written by guard
    /// denial emission and subject propagation, both unreachable while
    /// `guard`/`named_guards`/`auth` stay unset (checked below);
    /// `keepalive` is never read on the invoke path.
    fn minimal_eligible(&self, req: &PipelineRequest<'_>) -> bool {
        let csrf_bites = req.headers().contains_key("cookie")
            && !matches!(req.method(), "GET" | "HEAD" | "OPTIONS");
        #[cfg(feature = "resilience")]
        let error_chain_clear = self.error_chain.route_status().is_none()
            && self.error_chain.group_status().is_none()
            && self.error_chain.global_status().is_none()
            && self.error_chain.default_status().is_none();
        #[cfg(not(feature = "resilience"))]
        let error_chain_clear = true;
        !csrf_bites
            && self.allowed_hosts.is_none()
            && self.allowed_origins.is_none()
            && self.skip_paths.is_empty()
            && self.max_response_bytes.is_none()
            && self.uniform_quota.is_none()
            && self.pre_rate.is_none()
            && self.pre_gcra.is_none()
            && self.post_rate.is_none()
            && self.token_bucket.is_none()
            && self.window_limiter.is_none()
            && self.auth.is_none()
            && self.guard.is_none()
            && self.named_guards.is_empty()
            && self.exception_filters.is_empty()
            && self.idempotency.is_none()
            && self.breaker.is_none()
            && self.breaker_probe.is_none()
            && self.chain_valid
            && self.route_breakers.is_empty()
            && self.bulkhead.is_none()
            && self.breaker_observer.is_none()
            && self.shedder.is_none()
            && self.bruteforce.is_none()
            && self.retry.is_none()
            && self.timeout_ms.is_none()
            && self.request_scope.is_none()
            && self.rate_key_resolver.is_none()
            && self.rate_key_path_resolver.is_none()
            && self.route_table.is_none()
            && self.features.is_empty()
            && self.feature_checker.is_none()
            && self.chain.is_none()
            && self.hooks.is_empty()
            && self.interceptors.is_empty()
            && self.route_interceptors.is_empty()
            && self.csrf_cookie_mode.is_none()
            && !self.dynamic_etag
            && matches!(self.failure_policy, FailurePolicy::FailClosed)
            && error_chain_clear
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use orion_contracts::{
        BoxFuture, CallContext, CancellationToken, CorrelationId, DomainError, ErrorKind,
        OperationCall, OperationInvoker, OperationOutput, ProjectionRole, ReadConsistency,
        TenantScope, Uuid,
    };
    use orion_resilience::RateLimiter;
    use orion_runtime::PipelineStage;

    use super::super::{Pipeline, PipelineRequest};

    struct Counting {
        calls: Arc<AtomicUsize>,
        fail: bool,
    }

    impl OperationInvoker for Counting {
        fn invoke<'a>(
            &'a self,
            _ctx: &'a CallContext,
            call: OperationCall,
        ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let fail = self.fail;
            Box::pin(async move {
                if fail {
                    return Err(DomainError::new(
                        ErrorKind::Internal,
                        "DOWN",
                        "secret internals",
                    ));
                }
                Ok(OperationOutput { status: 201, payload: call.payload, metadata: BTreeMap::new() })
            })
        }
    }

    fn context() -> CallContext {
        CallContext::new(
            TenantScope::Global,
            CorrelationId::new(Uuid::from_bytes([9; 16])),
            CancellationToken::new(),
            ReadConsistency::Primary,
            ProjectionRole::Authenticated,
        )
    }

    fn call() -> OperationCall {
        OperationCall {
            operation: String::from("probe.run"),
            payload: b"payload-bytes".to_vec(),
            metadata: BTreeMap::new(),
        }
    }

    fn invoker(calls: &Arc<AtomicUsize>) -> Counting {
        Counting { calls: Arc::clone(calls), fail: false }
    }

    fn failing_invoker(calls: &Arc<AtomicUsize>) -> Counting {
        Counting { calls: Arc::clone(calls), fail: true }
    }

    #[tokio::test]
    async fn unconfigured_pipeline_runs_all_seven_stages() {
        let calls = Arc::new(AtomicUsize::new(0));
        let echo = invoker(&calls);
        let ctx = context();
        let call = call();
        let mut pipeline = Pipeline::new();
        let out = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &echo, &BTreeMap::new(), "GET", "/probe"))
            .await
            .expect("minimal dispatch serves");
        assert_eq!(out.status, 201, "handler status passes through");
        assert_eq!(out.payload, b"payload-bytes", "handler payload passes through");
        assert_eq!(
            pipeline.stages(),
            [
                PipelineStage::Ingress,
                PipelineStage::Security,
                PipelineStage::Auth,
                PipelineStage::AccessGate,
                PipelineStage::Resilience,
                PipelineStage::Handler,
                PipelineStage::Egress,
            ],
            "all seven stages recorded in order"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1, "invoker called once");
    }

    #[tokio::test]
    async fn traversal_path_never_reaches_the_invoker() {
        let calls = Arc::new(AtomicUsize::new(0));
        let echo = invoker(&calls);
        let ctx = context();
        let call = call();
        let mut pipeline = Pipeline::new();
        let result = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &echo, &BTreeMap::new(), "GET", "/%2e%2e/admin"))
            .await;
        assert!(result.is_err(), "traversal path rejected like the full path");
        assert_eq!(calls.load(Ordering::SeqCst), 0, "invoker not called");
        assert!(pipeline.stages().is_empty(), "rejection before any stage");
    }

    #[tokio::test]
    async fn crlf_header_value_rejected_at_ingress() {
        let calls = Arc::new(AtomicUsize::new(0));
        let echo = invoker(&calls);
        let ctx = context();
        let call = call();
        let headers = BTreeMap::from([(String::from("x-note"), String::from("a\r\nb"))]);
        let mut pipeline = Pipeline::new();
        let result = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &echo, &headers, "GET", "/probe"))
            .await;
        assert!(result.is_err(), "CRLF value rejected at ingress");
        assert_eq!(calls.load(Ordering::SeqCst), 0, "invoker not called");
        assert_eq!(pipeline.stages(), [PipelineStage::Ingress], "only ingress recorded");
    }

    #[tokio::test]
    async fn cookie_mutation_stays_on_the_full_csrf_path() {
        let calls = Arc::new(AtomicUsize::new(0));
        let echo = invoker(&calls);
        let ctx = context();
        let call = call();
        let headers = BTreeMap::from([(String::from("cookie"), String::from("session=abc"))]);
        let mut pipeline = Pipeline::new();
        let result = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &echo, &headers, "POST", "/probe"))
            .await;
        let error = result.expect_err("cookie mutation without CSRF tokens is denied");
        assert_eq!(error.kind(), ErrorKind::Forbidden, "CSRF denial keeps full-path kind");
        assert_eq!(calls.load(Ordering::SeqCst), 0, "invoker not called");
    }

    #[tokio::test]
    async fn configured_limiter_stays_on_the_full_path() {
        let calls = Arc::new(AtomicUsize::new(0));
        let echo = invoker(&calls);
        let ctx = context();
        let call = call();
        let mut pipeline = Pipeline::new().with_pre_rate_limit(RateLimiter::new(1, 60_000));
        let first = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &echo, &BTreeMap::new(), "GET", "/probe").with_client_ip("203.0.113.9"))
            .await
            .expect("first call passes");
        assert_eq!(first.status, 201, "first call admitted");
        let second = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &echo, &BTreeMap::new(), "GET", "/probe").with_client_ip("203.0.113.9"))
            .await
            .expect("limiter rejection is an output");
        assert_eq!(second.status, 429, "second call rate limited by the full path");
    }

    #[tokio::test]
    async fn duplicate_host_headers_rejected_at_ingress() {
        let calls = Arc::new(AtomicUsize::new(0));
        let echo = invoker(&calls);
        let ctx = context();
        let call = call();
        let headers = BTreeMap::from([
            (String::from("Host"), String::from("one.example.test")),
            (String::from("host"), String::from("two.example.test")),
        ]);
        let mut pipeline = Pipeline::new();
        let result = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &echo, &headers, "GET", "/probe"))
            .await;
        assert!(result.is_err(), "duplicate Host rejected at ingress");
        assert_eq!(calls.load(Ordering::SeqCst), 0, "invoker not called");
        assert_eq!(pipeline.stages(), [PipelineStage::Ingress], "only ingress recorded");
    }

    #[tokio::test]
    async fn safe_methods_and_cookieless_mutation_stay_minimal() {
        for (method, headers) in [
            ("OPTIONS", BTreeMap::from([(String::from("cookie"), String::from("session=abc"))])),
            ("GET", BTreeMap::from([(String::from("cookie"), String::from("session=abc"))])),
            ("POST", BTreeMap::new()),
        ] {
            let calls = Arc::new(AtomicUsize::new(0));
            let echo = invoker(&calls);
            let ctx = context();
            let call = call();
            let mut pipeline = Pipeline::new();
            let out = pipeline
                .invoke(PipelineRequest::new(&ctx, &call, &echo, &headers, method, "/probe"))
                .await
                .unwrap_or_else(|_| panic!("{method} must be served"));
            assert_eq!(out.status, 201, "{method} served by the invoker");
            assert_eq!(calls.load(Ordering::SeqCst), 1, "{method} reaches the invoker once");
            assert_eq!(pipeline.stages().len(), 7, "{method} records all stages");
        }
    }

    #[tokio::test]
    async fn configured_body_cap_stays_minimal_and_is_enforced() {
        let calls = Arc::new(AtomicUsize::new(0));
        let echo = invoker(&calls);
        let ctx = context();
        let call = call();
        let mut roomy = Pipeline::new().with_max_body_bytes(1_000);
        let out = roomy
            .invoke(PipelineRequest::new(&ctx, &call, &echo, &BTreeMap::new(), "POST", "/probe"))
            .await
            .expect("under-cap payload served");
        assert_eq!(out.status, 201, "under-cap payload reaches the invoker");
        assert_eq!(roomy.stages().len(), 7, "cap-only pipeline stays on the minimal path");

        let mut tight = Pipeline::new().with_max_body_bytes(4);
        let error = tight
            .invoke(PipelineRequest::new(&ctx, &call, &echo, &BTreeMap::new(), "POST", "/probe"))
            .await
            .expect_err("over-cap payload rejected");
        assert_eq!(error.kind(), ErrorKind::PayloadTooLarge, "actual-size cap kind matches full path");
        assert_eq!(error.code(), "PAYLOAD_TOO_LARGE", "actual-size cap code matches full path");
        assert_eq!(
            tight.stages(),
            [PipelineStage::Ingress, PipelineStage::Security, PipelineStage::Auth],
            "cap rejection stops after the auth stage"
        );

        let declared_headers = BTreeMap::from([(String::from("content-length"), String::from("100"))]);
        let mut declared = Pipeline::new().with_max_body_bytes(50);
        let error = declared
            .invoke(PipelineRequest::new(&ctx, &call, &echo, &declared_headers, "POST", "/probe"))
            .await
            .expect_err("declared length over cap rejected");
        assert_eq!(error.kind(), ErrorKind::PayloadTooLarge, "declared-size cap kind matches full path");
        assert_eq!(calls.load(Ordering::SeqCst), 1, "only the under-cap call reached the invoker");
    }

    #[tokio::test]
    async fn handler_error_is_translated_and_redacted() {
        let calls = Arc::new(AtomicUsize::new(0));
        let echo = failing_invoker(&calls);
        let ctx = context();
        let call = call();
        let mut pipeline = Pipeline::new();
        let error = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &echo, &BTreeMap::new(), "GET", "/probe"))
            .await
            .expect_err("handler failure surfaces");
        assert_eq!(error.message(), "internal operation failure", "5xx message redacted");
        assert_eq!(pipeline.stages().len(), 7, "all stages recorded on handler error");
    }
}
