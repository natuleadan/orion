//! Error recovery, redaction, and lease semantics.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, CorrelationId, DomainError, ErrorKind,
    OperationCall, OperationInvoker, OperationOutput, ProjectionRole, ReadConsistency, TenantScope,
    Uuid,
};
use orion_server::{InvocationInterceptor, ErrorRecoverer, Pipeline, PipelineRequest};
use orion_resilience::IdempotencyGuard;

#[derive(Debug)]
struct FailingInvoker;

impl OperationInvoker for FailingInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async {
            Err(DomainError::new(ErrorKind::Internal, "INVOKER_FAILURE", "operation failed"))
        })
    }
}

fn context() -> CallContext {
    CallContext::new(
        TenantScope::Global,
        CorrelationId::new(Uuid::from_bytes([7; 16])),
        CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Authenticated,
    )
}

fn mk_call(operation: &str, payload: &[u8]) -> OperationCall {
    OperationCall {
        operation: operation.to_owned(),
        payload: payload.to_vec(),
        metadata: BTreeMap::new(),
    }
}

fn run<F>(f: F)
where
    F: std::future::Future<Output = ()>,
{
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("current-thread runtime")
        .block_on(f);
}

#[test]
fn error_recoverers_recover_last_registered_wins_else_propagate() {
    #[derive(Debug)]
    struct Recover {
        payload: &'static [u8],
        only_code: Option<&'static str>,
    }

    impl ErrorRecoverer for Recover {
        fn try_recover<'a>(
            &'a self,
            _ctx: &'a CallContext,
            error: &'a DomainError,
        ) -> BoxFuture<'a, Option<OperationOutput>> {
            Box::pin(async move {
                if self.only_code.is_some_and(|code| code != error.code()) {
                    return None;
                }
                Some(OperationOutput {
                    status: 200,
                    payload: self.payload.to_vec(),
                    metadata: BTreeMap::new(),
                })
            })
        }
    }

    run(async {
        let empty = BTreeMap::new();
        let ctx = context();
        let failing = FailingInvoker;

        let mut recovering = Pipeline::new().with_error_recoverer(Arc::new(Recover {
            payload: b"fallback",
            only_code: Some("INVOKER_FAILURE"),
        }));
        let call = mk_call("orders.create", b"{}");
        let out = recovering
            .invoke(PipelineRequest::new(&ctx, &call, &failing, &empty, "POST", "/o"))
            .await
            .expect("filter recovers the handler error");
        assert_eq!(out.payload, b"fallback");

        let mut passthrough = Pipeline::new().with_error_recoverer(Arc::new(Recover {
            payload: b"never",
            only_code: Some("OTHER_CODE"),
        }));
        let call2 = mk_call("orders.create", b"{}");
        let err = passthrough
            .invoke(PipelineRequest::new(&ctx, &call2, &failing, &empty, "POST", "/o"))
            .await
            .expect_err("non-matching filter propagates the error");
        assert_eq!(err.code(), "INVOKER_FAILURE");

        let mut last_wins = Pipeline::new()
            .with_error_recoverer(Arc::new(Recover { payload: b"first", only_code: None }))
            .with_error_recoverer(Arc::new(Recover { payload: b"second", only_code: None }));
        let call3 = mk_call("orders.create", b"{}");
        let out3 = last_wins
            .invoke(PipelineRequest::new(&ctx, &call3, &failing, &empty, "POST", "/o"))
            .await
            .expect("last registered recoverer recovers");
        assert_eq!(out3.payload, b"second");
    });
}

#[test]
fn filters_observe_only_translated_errors_and_complete_the_lease() {
    struct SecretFail;
    impl std::fmt::Debug for SecretFail {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("SecretFail")
        }
    }
    impl OperationInvoker for SecretFail {
        fn invoke<'a>(
            &'a self,
            _ctx: &'a CallContext,
            _call: OperationCall,
        ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
            Box::pin(async move {
                Err(DomainError::new(
                    ErrorKind::Internal,
                    "DB_SECRET",
                    "db exploded at 10.0.0.1",
                ))
            })
        }
    }

    #[derive(Debug)]
    struct Capture {
        seen: Arc<std::sync::Mutex<String>>,
    }
    impl ErrorRecoverer for Capture {
        fn try_recover<'a>(
            &'a self,
            _ctx: &'a CallContext,
            error: &'a DomainError,
        ) -> BoxFuture<'a, Option<OperationOutput>> {
            Box::pin(async move {
                *self.seen.lock().expect("seen lock") = error.message().to_string();
                Some(OperationOutput {
                    status: 200,
                    payload: b"recovered".to_vec(),
                    metadata: BTreeMap::new(),
                })
            })
        }
    }

    run(async {
        let empty = BTreeMap::new();
        let ctx = context();
        let seen = Arc::new(std::sync::Mutex::new(String::new()));
        let mut pipeline =
            Pipeline::new().with_error_recoverer(Arc::new(Capture { seen: Arc::clone(&seen) }));
        let call = mk_call("orders.create", b"{}");
        let out = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &SecretFail, &empty, "POST", "/o"))
            .await
            .expect("filter recovers");
        assert_eq!(out.payload, b"recovered");
        assert_eq!(
            seen.lock().expect("seen lock").as_str(),
            "internal operation failure",
            "filters never observe unredacted internal detail"
        );
    });
}

#[test]
fn filter_recovery_completes_idempotency_lease_and_replays() {
    struct CountingFailer {
        calls: Arc<AtomicU32>,
    }
    impl std::fmt::Debug for CountingFailer {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("CountingFailer")
        }
    }
    impl OperationInvoker for CountingFailer {
        fn invoke<'a>(
            &'a self,
            _ctx: &'a CallContext,
            _call: OperationCall,
        ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                Err(DomainError::new(ErrorKind::Internal, "INVOKER_FAILURE", "operation failed"))
            })
        }
    }

    #[derive(Debug)]
    struct RecoverAll;
    impl ErrorRecoverer for RecoverAll {
        fn try_recover<'a>(
            &'a self,
            _ctx: &'a CallContext,
            _error: &'a DomainError,
        ) -> BoxFuture<'a, Option<OperationOutput>> {
            Box::pin(async move {
                Some(OperationOutput {
                    status: 200,
                    payload: b"fallback".to_vec(),
                    metadata: BTreeMap::new(),
                })
            })
        }
    }

    run(async {
        let ctx = context();
        let invoker = CountingFailer { calls: Arc::new(AtomicU32::new(0)) };
        let calls = Arc::clone(&invoker.calls);
        let mut pipeline = Pipeline::new()
            .with_idempotency(IdempotencyGuard::new(60_000))
            .with_error_recoverer(Arc::new(RecoverAll));
        let idem_headers = BTreeMap::from([(String::from("idempotency-key"), String::from("recover-1"))]);
        for _ in 0..2 {
            let call = mk_call("orders.create", b"{}");
            let out = pipeline
                .invoke(PipelineRequest::new(&ctx, &call, &invoker, &idem_headers, "POST", "/orders"))
                .await
                .expect("recovered");
            assert_eq!(out.payload, b"fallback");
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1, "second serve replays the completed lease");
    });
}

#[test]
fn filters_observe_interceptor_after_rewrites() {
    #[derive(Debug)]
    struct RewriteAfter;
    impl InvocationInterceptor for RewriteAfter {
        fn after<'a>(
            &'a self,
            _ctx: &'a CallContext,
            _call: &'a OperationCall,
            _headers: &'a BTreeMap<String, String>,
            outcome: &'a mut Result<OperationOutput, DomainError>,
        ) -> BoxFuture<'a, Result<(), DomainError>> {
            Box::pin(async move {
                if let Err(error) = outcome {
                    *outcome = Err(DomainError::new(
                        error.kind(),
                        "REWRITTEN",
                        "rewritten by interceptor",
                    ));
                }
                Ok(())
            })
        }
    }

    #[derive(Debug)]
    struct OnlyRewritten;
    impl ErrorRecoverer for OnlyRewritten {
        fn try_recover<'a>(
            &'a self,
            _ctx: &'a CallContext,
            error: &'a DomainError,
        ) -> BoxFuture<'a, Option<OperationOutput>> {
            Box::pin(async move {
                (error.code() == "REWRITTEN").then(|| OperationOutput {
                    status: 200,
                    payload: b"seen-rewrite".to_vec(),
                    metadata: BTreeMap::new(),
                })
            })
        }
    }

    run(async {
        let empty = BTreeMap::new();
        let ctx = context();
        let failing = FailingInvoker;
        let mut pipeline = Pipeline::new()
            .with_interceptor(Arc::new(RewriteAfter))
            .with_error_recoverer(Arc::new(OnlyRewritten));
        let call = mk_call("orders.create", b"{}");
        let out = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &failing, &empty, "POST", "/o"))
            .await
            .expect("filter sees the rewritten error and recovers");
        assert_eq!(out.payload, b"seen-rewrite");
    });
}


#[test]
fn idempotency_key_sorts_query_pairs() {
    #[derive(Debug)]
    struct CountingEcho {
        calls: Arc<AtomicU32>,
    }
    impl OperationInvoker for CountingEcho {
        fn invoke<'a>(
            &'a self,
            _ctx: &'a CallContext,
            call: OperationCall,
        ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                Ok(OperationOutput { status: 200, payload: call.payload, metadata: BTreeMap::new() })
            })
        }
    }

    run(async {
        let ctx = context();
        let invoker = CountingEcho { calls: Arc::new(AtomicU32::new(0)) };
        let calls = Arc::clone(&invoker.calls);
        let headers =
            BTreeMap::from([(String::from("idempotency-key"), String::from("req-sorted-1"))]);
        let mut pipeline = Pipeline::new().with_idempotency(IdempotencyGuard::new(60_000));
        let call = mk_call("orders.create", b"{}");
        let first = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &invoker, &headers, "POST", "/orders?b=2&a=1"))
            .await
            .expect("first request executes");
        let second = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &invoker, &headers, "POST", "/orders?a=1&b=2"))
            .await
            .expect("reordered query replays");
        assert_eq!(second.payload, first.payload, "replay returns the stored response");
        assert_eq!(calls.load(Ordering::SeqCst), 1, "sorted query shares one idempotency key");
        // A %3F inside a path segment is path data, not the query delimiter:
        // /a%3Fb/c?x=1 and /a?x=1 are different requests and must not replay.
        let encoded = PipelineRequest::new(&ctx, &call, &invoker, &headers, "POST", "/a%3Fb/c?x=1");
        pipeline.invoke(encoded).await.expect("encoded path executes");
        let plain = PipelineRequest::new(&ctx, &call, &invoker, &headers, "POST", "/a?x=1");
        pipeline.invoke(plain).await.expect("plain path executes separately");
        assert_eq!(calls.load(Ordering::SeqCst), 3, "encoded and plain paths keep distinct keys");
    });
}
