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
    async fn configured_limiter_stays_exact_on_the_minimal_path() {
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
        assert_eq!(pipeline.stages().len(), 7, "admitted call records all stages");
        let second = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &echo, &BTreeMap::new(), "GET", "/probe").with_client_ip("203.0.113.9"))
            .await
            .expect("limiter rejection is an output");
        assert_eq!(second.status, 429, "second call rate limited exactly like the full path");
        assert_eq!(
            pipeline.stages(),
            [PipelineStage::Ingress, PipelineStage::Security, PipelineStage::Auth],
            "429 stops after the auth stage like the full path",
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1, "rejected call never reaches the invoker");
    }

    #[tokio::test]
    async fn pre_rate_permit_is_burned_before_the_body_cap() {
        let calls = Arc::new(AtomicUsize::new(0));
        let echo = invoker(&calls);
        let ctx = context();
        let call = call();
        let mut pipeline = Pipeline::new()
            .with_pre_rate_limit(RateLimiter::new(1, 60_000))
            .with_max_body_bytes(4);
        let over_cap = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &echo, &BTreeMap::new(), "POST", "/probe").with_client_ip("203.0.113.9"))
            .await
            .expect_err("over-cap payload rejected after consuming");
        assert_eq!(over_cap.kind(), ErrorKind::PayloadTooLarge, "cap rejects after the permit is burned");
        let second = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &echo, &BTreeMap::new(), "POST", "/probe").with_client_ip("203.0.113.9"))
            .await
            .expect("second call is a limiter output");
        assert_eq!(second.status, 429, "burned permit rate-limits the next call like the full path");
        assert_eq!(calls.load(Ordering::SeqCst), 0, "invoker never reached");
    }

    #[tokio::test]
    async fn pre_rate_permit_is_released_on_handler_server_failure() {
        let calls = Arc::new(AtomicUsize::new(0));
        let failing = failing_invoker(&calls);
        let ctx = context();
        let call = call();
        let mut pipeline = Pipeline::new().with_pre_rate_limit(RateLimiter::new(1, 60_000));
        for attempt in 1..=2 {
            let outcome = pipeline
                .invoke(PipelineRequest::new(&ctx, &call, &failing, &BTreeMap::new(), "GET", "/probe").with_client_ip("203.0.113.9"))
                .await;
            assert!(outcome.is_err(), "attempt {attempt} reaches the failing handler instead of the limiter");
        }
        assert_eq!(calls.load(Ordering::SeqCst), 2, "both attempts reached the handler after refund");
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
    async fn zero_max_body_bytes_means_unlimited() {
        let calls = Arc::new(AtomicUsize::new(0));
        let echo = invoker(&calls);
        let ctx = context();
        let call = call();
        let mut unlimited = Pipeline::new().with_max_body_bytes(0);
        let out = unlimited
            .invoke(PipelineRequest::new(&ctx, &call, &echo, &BTreeMap::new(), "POST", "/probe"))
            .await
            .expect("zero cap is unlimited");
        assert_eq!(out.status, 201, "payload reaches the invoker without a cap");
        assert_eq!(unlimited.effective_max_body_bytes("/probe"), usize::MAX, "zero cap reaches the reader layer as unlimited");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn owned_call_is_moved_on_the_minimal_path() {
        let calls = Arc::new(AtomicUsize::new(0));
        let echo = invoker(&calls);
        let ctx = context();
        let mut pipeline = Pipeline::new();
        let out = pipeline
            .invoke(PipelineRequest::new_owned(&ctx, call(), &echo, &BTreeMap::new(), "GET", "/probe"))
            .await
            .expect("owned call served");
        assert_eq!(out.status, 201, "handler status passes through");
        assert_eq!(out.payload, b"payload-bytes", "moved call payload reaches the invoker intact");
        assert_eq!(calls.load(Ordering::SeqCst), 1, "invoker called once");
    }

    struct MutatingFailOnce {
        seen: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
    }

    impl OperationInvoker for MutatingFailOnce {
        fn invoke<'a>(
            &'a self,
            _ctx: &'a CallContext,
            mut call: OperationCall,
        ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
            Box::pin(async move {
                self.seen.lock().expect("seen lock").push(call.payload.clone());
                if self.seen.lock().expect("seen lock").len() == 1 {
                    call.payload.push(0xFF);
                    call.metadata.insert(String::from("mutated"), String::from("yes"));
                    return Err(DomainError::new(ErrorKind::Internal, "DOWN", "boom"));
                }
                Ok(OperationOutput { status: 201, payload: call.payload, metadata: BTreeMap::new() })
            })
        }
    }

    #[tokio::test]
    async fn owned_call_stays_pristine_across_retries() {
        use orion_resilience::RetryPolicy;

        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let invoker = MutatingFailOnce { seen: Arc::clone(&seen) };
        let ctx = context();
        let mut pipeline = Pipeline::new().with_retry(RetryPolicy::new(2, 0, 0));
        let out = pipeline
            .invoke(PipelineRequest::new_owned(&ctx, call(), &invoker, &BTreeMap::new(), "GET", "/probe"))
            .await
            .expect("retry recovers");
        assert_eq!(out.status, 201, "second attempt succeeds");
        assert_eq!(out.payload, b"payload-bytes", "retry payload is the pristine call");
        let seen = seen.lock().expect("seen lock");
        assert_eq!(seen.len(), 2, "two attempts made");
        assert_eq!(seen[0], b"payload-bytes", "first attempt saw the pristine payload");
        assert_eq!(seen[1], b"payload-bytes", "second attempt is not contaminated by the first mutation");
    }

    struct PayloadProbe {
        seen_len: Arc<AtomicUsize>,
    }

    impl crate::interceptor::InvocationInterceptor for PayloadProbe {
        fn after<'a>(
            &'a self,
            _ctx: &'a CallContext,
            call: &'a OperationCall,
            _headers: &'a BTreeMap<String, String>,
            _outcome: &'a mut Result<OperationOutput, DomainError>,
        ) -> BoxFuture<'a, Result<(), DomainError>> {
            Box::pin(async move {
                self.seen_len.store(call.payload.len(), Ordering::SeqCst);
                Ok(())
            })
        }
    }

    #[tokio::test]
    async fn owned_call_stays_visible_to_after_interceptors() {
        let calls = Arc::new(AtomicUsize::new(0));
        let echo = invoker(&calls);
        let seen_len = Arc::new(AtomicUsize::new(0));
        let ctx = context();
        let mut pipeline = Pipeline::new().with_interceptor(Arc::new(PayloadProbe { seen_len: Arc::clone(&seen_len) }));
        let out = pipeline
            .invoke(PipelineRequest::new_owned(&ctx, call(), &echo, &BTreeMap::new(), "GET", "/probe"))
            .await
            .expect("intercepted call served");
        assert_eq!(out.status, 201, "handler status passes through");
        assert_eq!(seen_len.load(Ordering::SeqCst), 13, "after interceptor still reads the real payload");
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
