//! Pipeline interceptor integration: onion order, short-circuit, recovery.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, CorrelationId, DomainError, ErrorKind,
    OperationCall, OperationInvoker, OperationOutput, ProjectionRole, ReadConsistency, TenantScope,
    Uuid,
};
use orion_contracts::CacheStore;
use orion_facade::shared::SharedGuards;
use orion_facade::{InvocationInterceptor, InterceptDecision, Pipeline, PipelineRequest, ResponseCache};
use orion_resilience::{CallOutcome, TripGate};
use orion_runtime::InMemoryCacheStore;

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

#[derive(Debug)]
struct Recorder {
    name: &'static str,
    trace: Arc<std::sync::Mutex<Vec<String>>>,
    short_circuit: Option<OperationOutput>,
    recover: bool,
    fail_before: bool,
}

impl InvocationInterceptor for Recorder {
    fn before<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _call: &'a OperationCall,
        _headers: &'a BTreeMap<String, String>,
    ) -> BoxFuture<'a, Result<InterceptDecision, DomainError>> {
        Box::pin(async move {
            self.trace.lock().expect("trace lock").push(format!("{}-before", self.name));
            if self.fail_before {
                return Err(DomainError::new(ErrorKind::Internal, "BEFORE_FAIL", "before failed"));
            }
            Ok(match &self.short_circuit {
                Some(output) => InterceptDecision::ShortCircuit(output.clone()),
                None => InterceptDecision::Continue,
            })
        })
    }

    fn after<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _call: &'a OperationCall,
        _headers: &'a BTreeMap<String, String>,
        outcome: &'a mut Result<OperationOutput, DomainError>,
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async move {
            self.trace.lock().expect("trace lock").push(format!("{}-after", self.name));
            if self.recover {
                if outcome.is_err() {
                    *outcome = Ok(OperationOutput {
                        status: 200,
                        payload: b"recovered".to_vec(),
                        metadata: BTreeMap::new(),
                    });
                }
            } else if let Ok(output) = outcome {
                output.payload.push(b'!');
            }
            Ok(())
        })
    }
}


#[test]
fn interceptors_wrap_handler_with_onion_symmetry() {
    struct Echo {
        calls: Arc<AtomicU32>,
    }
    impl std::fmt::Debug for Echo {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("Echo")
        }
    }
    impl OperationInvoker for Echo {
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
        let empty = BTreeMap::new();
        let ctx = context();
        let trace = Arc::new(std::sync::Mutex::new(Vec::new()));
        let invoker = Echo { calls: Arc::new(AtomicU32::new(0)) };
        let calls = Arc::clone(&invoker.calls);

        // Onion order + after transforms the payload twice.
        let call = mk_call("orders.create", b"{}");
        let mut pipeline = Pipeline::new()
            .with_interceptor(Arc::new(Recorder {
                name: "a",
                trace: Arc::clone(&trace),
                short_circuit: None,
                recover: false,
                fail_before: false,
            }))
            .with_interceptor(Arc::new(Recorder {
                name: "b",
                trace: Arc::clone(&trace),
                short_circuit: None,
                recover: false,
                fail_before: false,
            }));
        let req = PipelineRequest::new(&ctx, &call, &invoker, &empty, "POST", "/o");
        let output = pipeline.invoke(req).await.expect("handler runs");
        assert_eq!(output.payload, b"{}!!", "both after phases transform the output");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            trace.lock().expect("trace lock").as_slice(),
            ["a-before", "b-before", "b-after", "a-after"]
        );

        // Short-circuit: handler never runs, Entered afters still unwind.
        trace.lock().expect("trace lock").clear();
        let cached = OperationOutput { status: 201, payload: b"cached".to_vec(), metadata: BTreeMap::new() };
        let mut caching = Pipeline::new().with_interceptor(Arc::new(Recorder {
            name: "cache",
            trace: Arc::clone(&trace),
            short_circuit: Some(cached),
            recover: false,
            fail_before: false,
        }));
        let second_call = mk_call("orders.create", b"{}");
        let second_req = PipelineRequest::new(&ctx, &second_call, &invoker, &empty, "POST", "/o");
        let cached_out = caching.invoke(second_req).await.expect("short-circuit output");
        assert_eq!(cached_out.status, 201);
        assert_eq!(cached_out.payload, b"cached!", "after transforms short-circuit output too");
        assert_eq!(calls.load(Ordering::SeqCst), 1, "handler untouched on short-circuit");
        assert_eq!(
            trace.lock().expect("trace lock").as_slice(),
            ["cache-before", "cache-after"]
        );

        // After-phase error recovery: handler failure becomes fallback Ok.
        let failing = FailingInvoker;
        let mut recovering = Pipeline::new().with_interceptor(Arc::new(Recorder {
            name: "recover",
            trace: Arc::clone(&trace),
            short_circuit: None,
            recover: true,
            fail_before: false,
        }));
        let third_call = mk_call("orders.create", b"{}");
        let req3 = PipelineRequest::new(&ctx, &third_call, &failing, &empty, "POST", "/o");
        let recovered = recovering.invoke(req3).await.expect("after recovers the error");
        assert_eq!(recovered.payload, b"recovered");
    });
}

#[test]
fn response_cache_serves_hits_without_calling_handler_again() {
    struct Counting {
        calls: Arc<AtomicU32>,
    }
    impl std::fmt::Debug for Counting {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("Counting")
        }
    }
    impl OperationInvoker for Counting {
        fn invoke<'a>(
            &'a self,
            _ctx: &'a CallContext,
            _call: OperationCall,
        ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                Ok(OperationOutput {
                    status: 200,
                    payload: format!("rows-{n}").into_bytes(),
                    metadata: BTreeMap::new(),
                })
            })
        }
    }

    run(async {
        let empty = BTreeMap::new();
        let invoker = Counting { calls: Arc::new(AtomicU32::new(0)) };
        let calls = Arc::clone(&invoker.calls);
        let store: Arc<dyn CacheStore> = Arc::new(InMemoryCacheStore::new());
        let cache = Arc::new(ResponseCache::new(
            store,
            60_000,
            String::from("orders:list"),
        ));
        let admin_ctx = context();
        let public_ctx = CallContext::new(
            TenantScope::Global,
            CorrelationId::new(Uuid::from_bytes([7; 16])),
            CancellationToken::new(),
            ReadConsistency::Primary,
            ProjectionRole::Public,
        );

        let mut pipeline = Pipeline::new().with_interceptor(std::sync::Arc::<orion_facade::ResponseCache>::clone(&cache));
        let call = mk_call("orders.list", b"page=1");
        let first =
            pipeline.invoke(PipelineRequest::new(&admin_ctx, &call, &invoker, &empty, "GET", "/orders"))
                .await
                .expect("first call misses and runs handler");
        assert_eq!(first.payload, b"rows-0");
        let second =
            pipeline.invoke(PipelineRequest::new(&admin_ctx, &call, &invoker, &empty, "GET", "/orders"))
                .await
                .expect("second call hits");
        assert_eq!(second.payload, b"rows-0", "cached payload served verbatim");
        assert_eq!(calls.load(Ordering::SeqCst), 1, "handler ran once for two identical calls");

        // Different credential level never receives the cached entry.
        let public_out =
            pipeline.invoke(PipelineRequest::new(&public_ctx, &call, &invoker, &empty, "GET", "/orders"))
                .await
                .expect("public call misses");
        assert_eq!(public_out.payload, b"rows-1", "role change is a different cache entry");
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        // Prefix invalidation drops the route entries.
        assert_eq!(cache.invalidate_prefix().await.expect("invalidate"), 2, "both role entries dropped");
        let third =
            pipeline.invoke(PipelineRequest::new(&admin_ctx, &call, &invoker, &empty, "GET", "/orders"))
                .await
                .expect("post-invalidation miss");
        assert_eq!(third.payload, b"rows-2");
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    });
}

#[test]
fn before_failure_through_pipeline_unwinds_entered_only() {
    #[derive(Debug)]
    struct FailBefore {
        trace: Arc<std::sync::Mutex<Vec<String>>>,
    }
    impl InvocationInterceptor for FailBefore {
        fn before<'a>(
            &'a self,
            _ctx: &'a CallContext,
            _call: &'a OperationCall,
            _headers: &'a BTreeMap<String, String>,
        ) -> BoxFuture<'a, Result<InterceptDecision, DomainError>> {
            Box::pin(async move {
                self.trace.lock().expect("trace lock").push(String::from("b-before"));
                Err(DomainError::new(ErrorKind::Internal, "BEFORE_FAIL", "before failed"))
            })
        }
        fn after<'a>(
            &'a self,
            _ctx: &'a CallContext,
            _call: &'a OperationCall,
            _headers: &'a BTreeMap<String, String>,
            _outcome: &'a mut Result<OperationOutput, DomainError>,
        ) -> BoxFuture<'a, Result<(), DomainError>> {
            Box::pin(async move {
                self.trace.lock().expect("trace lock").push(String::from("b-after"));
                Ok(())
            })
        }
    }

    run(async {
        let empty = BTreeMap::new();
        let ctx = context();
        let trace = Arc::new(std::sync::Mutex::new(Vec::new()));
        let invoker = CountingEcho { calls: Arc::new(AtomicU32::new(0)) };
        let calls = Arc::clone(&invoker.calls);
        let mut pipeline = Pipeline::new()
            .with_interceptor(Arc::new(Recorder {
                name: "a",
                trace: Arc::clone(&trace),
                short_circuit: None,
                recover: false,
                fail_before: false,
            }))
            .with_interceptor(Arc::new(FailBefore { trace: Arc::clone(&trace) }));
        let call = mk_call("orders.create", b"{}");
        let err = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &invoker, &empty, "POST", "/o"))
            .await
            .expect_err("before failure becomes the outcome");
        assert_eq!(err.code(), "BEFORE_FAIL");
        assert_eq!(calls.load(Ordering::SeqCst), 0, "handler never runs");
        assert_eq!(
            trace.lock().expect("trace lock").as_slice(),
            ["a-before", "b-before", "a-after"],
            "only the already-entered outer interceptor unwinds"
        );
    });
}

#[test]
fn short_circuit_bypasses_open_breaker_by_design() {
    run(async {
        let empty = BTreeMap::new();
        let ctx = context();
        let trace = Arc::new(std::sync::Mutex::new(Vec::new()));
        let invoker = CountingEcho { calls: Arc::new(AtomicU32::new(0)) };
        let calls = Arc::clone(&invoker.calls);
        let mut breaker = TripGate::new(1, 60_000);
        breaker.record_outcome(CallOutcome::ServerFailure, u64::MAX, None);
        let bundle = SharedGuards::new().with_breaker(breaker);
        let cached =
            OperationOutput { status: 200, payload: b"cached".to_vec(), metadata: BTreeMap::new() };
        let mut pipeline = Pipeline::new()
            .with_shared_bundle(&bundle)
            .with_interceptor(Arc::new(Recorder {
                name: "cache",
                trace,
                short_circuit: Some(cached),
                recover: false,
                fail_before: false,
            }));
        let call = mk_call("orders.create", b"{}");
        let out = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &invoker, &empty, "POST", "/o"))
            .await
            .expect("short-circuit serves despite the open breaker");
        assert_eq!(out.payload, b"cached!");
        assert_eq!(calls.load(Ordering::SeqCst), 0, "breaker-protected handler untouched");
    });
}

#[test]
fn ttl_zero_never_hits() {
    run(async {
        let empty = BTreeMap::new();
        let ctx = context();
        let invoker = CountingEcho { calls: Arc::new(AtomicU32::new(0)) };
        let calls = Arc::clone(&invoker.calls);
        let store: Arc<dyn CacheStore> = Arc::new(InMemoryCacheStore::new());
        let mut pipeline = Pipeline::new().with_interceptor(Arc::new(ResponseCache::new(
            store,
            0,
            String::from("orders:list"),
        )));
        for _ in 0..2 {
            let call = mk_call("orders.list", b"page=1");
            pipeline
                .invoke(PipelineRequest::new(&ctx, &call, &invoker, &empty, "GET", "/orders"))
                .await
                .expect("handler runs");
        }
        assert_eq!(calls.load(Ordering::SeqCst), 2, "ttl 0 expires immediately; no hits");
    });
}

#[test]
fn outer_transform_applies_once_per_serve_over_cached_base() {
    struct Rows {
        calls: Arc<AtomicU32>,
    }
    impl std::fmt::Debug for Rows {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("Rows")
        }
    }
    impl OperationInvoker for Rows {
        fn invoke<'a>(
            &'a self,
            _ctx: &'a CallContext,
            _call: OperationCall,
        ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                Ok(OperationOutput {
                    status: 200,
                    payload: format!("rows-{n}").into_bytes(),
                    metadata: BTreeMap::new(),
                })
            })
        }
    }

    run(async {
        let empty = BTreeMap::new();
        let ctx = context();
        let invoker = Rows { calls: Arc::new(AtomicU32::new(0)) };
        let calls = Arc::clone(&invoker.calls);
        let store: Arc<dyn CacheStore> = Arc::new(InMemoryCacheStore::new());
        let trace = Arc::new(std::sync::Mutex::new(Vec::new()));
        // Cache innermost: outer transform re-runs per serve over the
        // stored base payload, exactly once each time.
        let mut pipeline = Pipeline::new()
            .with_interceptor(Arc::new(Recorder {
                name: "outer",
                trace: Arc::clone(&trace),
                short_circuit: None,
                recover: false,
                fail_before: false,
            }))
            .with_interceptor(Arc::new(ResponseCache::new(
                store,
                60_000,
                String::from("orders:list"),
            )));
        for expected in [b"rows-0!".as_slice(), b"rows-0!".as_slice()] {
            let call = mk_call("orders.list", b"page=1");
            let out = pipeline
                .invoke(PipelineRequest::new(&ctx, &call, &invoker, &empty, "GET", "/orders"))
                .await
                .expect("served");
            assert_eq!(out.payload, expected, "outer transform applied once per serve");
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1, "second serve came from the cache");
        assert_eq!(
            trace.lock().expect("trace lock").as_slice(),
            ["outer-before", "outer-after", "outer-before", "outer-after"],
            "outer phases re-run around the cached base on every serve"
        );
    });
}


