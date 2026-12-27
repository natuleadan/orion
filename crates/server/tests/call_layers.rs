//! Opt-in call layers: ingress short-circuit, reverse unwind, idempotency and ceiling.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, CorrelationId, DomainError, ErrorKind,
    OperationCall, OperationInvoker, OperationOutput, ProjectionRole, ReadConsistency, TenantScope,
    Uuid,
};
use orion_resilience::IdempotencyGuard;
use orion_server::{CallLayer, Pipeline, PipelineRequest};

fn context() -> CallContext {
    CallContext::new(
        TenantScope::Global,
        CorrelationId::new(Uuid::from_bytes([17; 16])),
        CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Authenticated,
    )
}

fn run<F>(f: F)
where
    F: std::future::Future<Output = ()>,
{
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(f);
}

#[derive(Debug)]
struct TraceLayer {
    name: &'static str,
    events: Arc<Mutex<Vec<&'static str>>>,
    from: &'static [u8],
    to: &'static [u8],
}

impl CallLayer for TraceLayer {
    fn before<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _headers: &'a BTreeMap<String, String>,
    ) -> BoxFuture<'a, Result<Option<OperationOutput>, DomainError>> {
        Box::pin(async move {
            self.events.lock().expect("events lock").push(self.before_tag());
            Ok(None)
        })
    }

    fn after<'a>(
        &'a self,
        _ctx: &'a CallContext,
        outcome: &'a mut Result<OperationOutput, DomainError>,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.events.lock().expect("events lock").push(self.after_tag());
            if let Ok(output) = outcome
                && output.payload == self.from
            {
                output.payload = self.to.to_vec();
            }
        })
    }
}

impl TraceLayer {
    fn before_tag(&self) -> &'static str {
        match self.name {
            "one" => "b1",
            _ => "b2",
        }
    }
    fn after_tag(&self) -> &'static str {
        match self.name {
            "one" => "a1",
            _ => "a2",
        }
    }
}

#[derive(Debug)]
struct EchoInvoker {
    events: Arc<Mutex<Vec<&'static str>>>,
}

impl OperationInvoker for EchoInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        self.events.lock().expect("events lock").push("h");
        Box::pin(async {
            Ok(OperationOutput { status: 200, payload: b"h".to_vec(), metadata: BTreeMap::new() })
        })
    }
}

#[test]
fn layers_wrap_ingress_and_rewrite_before_idempotency_replay() {
    run(async {
        let events = Arc::new(Mutex::new(Vec::new()));
        let invoker = EchoInvoker { events: Arc::clone(&events) };
        let mut pipeline = Pipeline::new()
            .with_idempotency(IdempotencyGuard::new(60_000))
            .with_call_layer(Arc::new(TraceLayer { name: "one", events: Arc::clone(&events), from: b"h2", to: b"h21" }))
            .with_call_layer(Arc::new(TraceLayer { name: "two", events: Arc::clone(&events), from: b"h", to: b"h2" }));
        let headers = BTreeMap::from([(String::from("idempotency-key"), String::from("layer-1"))]);
        let ctx = context();
        for _ in 0..2 {
            let call = OperationCall { operation: String::from("orders.create"), payload: Vec::new(), metadata: BTreeMap::new() };
            let out = pipeline
                .invoke(PipelineRequest::new(&ctx, &call, &invoker, &headers, "POST", "/orders"))
                .await
                .expect("invoke");
            assert_eq!(out.payload, b"h21", "after layers rewrite output and replay stores it");
        }
        assert_eq!(
            *events.lock().expect("events lock"),
            vec!["b1", "b2", "h", "a2", "a1", "b1", "b2", "a2", "a1"],
            "handler runs once and layers wrap every invocation"
        );
    });
}

#[test]
fn short_circuit_skips_handler_and_unwinds_entered_layers() {
    #[derive(Debug)]
    struct ShortLayer {
        events: Arc<Mutex<Vec<&'static str>>>,
    }
    impl CallLayer for ShortLayer {
        fn before<'a>(
            &'a self,
            _ctx: &'a CallContext,
            _headers: &'a BTreeMap<String, String>,
        ) -> BoxFuture<'a, Result<Option<OperationOutput>, DomainError>> {
            Box::pin(async move {
                self.events.lock().expect("events lock").push("b2");
                Ok(Some(OperationOutput { status: 201, payload: b"short".to_vec(), metadata: BTreeMap::new() }))
            })
        }
        fn after<'a>(
            &'a self,
            _ctx: &'a CallContext,
            _outcome: &'a mut Result<OperationOutput, DomainError>,
        ) -> BoxFuture<'a, ()> {
            Box::pin(async move {
                self.events.lock().expect("events lock").push("a2");
            })
        }
    }

    run(async {
        let events = Arc::new(Mutex::new(Vec::new()));
        let invoker = EchoInvoker { events: Arc::clone(&events) };
        let mut pipeline = Pipeline::new()
            .with_call_layer(Arc::new(TraceLayer { name: "one", events: Arc::clone(&events), from: b"short", to: b"short" }))
            .with_call_layer(Arc::new(ShortLayer { events: Arc::clone(&events) }));
        let ctx = context();
        let call = OperationCall { operation: String::from("orders.list"), payload: Vec::new(), metadata: BTreeMap::new() };
        let out = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &invoker, &BTreeMap::new(), "GET", "/orders"))
            .await
            .expect("short-circuit output");
        assert_eq!(out.status, 201);
        assert_eq!(out.payload, b"short");
        assert_eq!(*events.lock().expect("events lock"), vec!["b1", "b2", "a2", "a1"], "handler skipped and entered layers unwind");
    });
}

#[test]
fn after_rewrite_still_honors_max_response_bytes() {
    run(async {
        let events = Arc::new(Mutex::new(Vec::new()));
        let invoker = EchoInvoker { events: Arc::clone(&events) };
        let mut pipeline = Pipeline::new()
            .with_max_response_bytes(3)
            .with_call_layer(Arc::new(TraceLayer { name: "one", events: Arc::clone(&events), from: b"h", to: b"0123456789" }));
        let ctx = context();
        let call = OperationCall { operation: String::from("orders.list"), payload: Vec::new(), metadata: BTreeMap::new() };
        let error = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &invoker, &BTreeMap::new(), "GET", "/orders"))
            .await
            .expect_err("ceiling applies after rewrite");
        assert_eq!(error.code(), "RESPONSE_CEILING_EXCEEDED");
    });
}

#[test]
fn minimal_path_does_not_bypass_call_layers() {
    run(async {
        let events = Arc::new(Mutex::new(Vec::new()));
        let invoker = EchoInvoker { events: Arc::clone(&events) };
        let mut pipeline = Pipeline::new()
            .with_call_layer(Arc::new(TraceLayer { name: "one", events: Arc::clone(&events), from: b"short", to: b"short" }));
        let ctx = context();
        let call = OperationCall { operation: String::from("orders.list"), payload: Vec::new(), metadata: BTreeMap::new() };
        let out = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &invoker, &BTreeMap::new(), "GET", "/orders"))
            .await
            .expect("invoke");
        assert_eq!(out.status, 200);
        assert_eq!(*events.lock().expect("events lock"), vec!["b1", "h", "a1"], "minimal path runs layers");
    });
}

#[test]
fn after_can_recover_error_and_panics_are_contained() {
    #[derive(Debug)]
    struct RecoverAfter;
    impl CallLayer for RecoverAfter {
        fn after<'a>(
            &'a self,
            _ctx: &'a CallContext,
            outcome: &'a mut Result<OperationOutput, DomainError>,
        ) -> BoxFuture<'a, ()> {
            Box::pin(async move {
                if outcome.is_err() {
                    *outcome = Ok(OperationOutput { status: 200, payload: b"fixed".to_vec(), metadata: BTreeMap::new() });
                }
            })
        }
    }
    #[derive(Debug)]
    struct PanicBefore;
    impl CallLayer for PanicBefore {
        fn before<'a>(
            &'a self,
            _ctx: &'a CallContext,
            _headers: &'a BTreeMap<String, String>,
        ) -> BoxFuture<'a, Result<Option<OperationOutput>, DomainError>> {
            Box::pin(async { panic!("layer panic") })
        }
    }
    #[derive(Debug)]
    struct FailInvoker;
    impl OperationInvoker for FailInvoker {
        fn invoke<'a>(
            &'a self,
            _ctx: &'a CallContext,
            _call: OperationCall,
        ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
            Box::pin(async { Err(DomainError::new(ErrorKind::Internal, "FAIL", "boom")) })
        }
    }

    run(async {
        let ctx = context();
        let call = OperationCall { operation: String::from("orders.create"), payload: Vec::new(), metadata: BTreeMap::new() };
        let mut recovered = Pipeline::new().with_call_layer(Arc::new(RecoverAfter));
        let out = recovered
            .invoke(PipelineRequest::new(&ctx, &call, &FailInvoker, &BTreeMap::new(), "POST", "/orders"))
            .await
            .expect("after recovers error");
        assert_eq!(out.payload, b"fixed");

        let events = Arc::new(Mutex::new(Vec::new()));
        let invoker = EchoInvoker { events: Arc::clone(&events) };
        let mut panicked = Pipeline::new()
            .with_call_layer(Arc::new(PanicBefore))
            .with_call_layer(Arc::new(TraceLayer { name: "one", events: Arc::clone(&events), from: b"short", to: b"short" }));
        let error = panicked
            .invoke(PipelineRequest::new(&ctx, &call, &invoker, &BTreeMap::new(), "POST", "/orders"))
            .await
            .expect_err("panic becomes domain error");
        assert_eq!(error.kind().http_status(), 500);
        assert!(events.lock().expect("events lock").iter().all(|event| *event != "h"), "handler not invoked after panic");
    });
}

#[test]
fn cancelled_request_skips_layers() {
    run(async {
        let events = Arc::new(Mutex::new(Vec::new()));
        let invoker = EchoInvoker { events: Arc::clone(&events) };
        let mut pipeline = Pipeline::new()
            .with_call_layer(Arc::new(TraceLayer { name: "one", events: Arc::clone(&events), from: b"short", to: b"short" }));
        let canceled = CallContext::new(
            TenantScope::Global,
            CorrelationId::new(Uuid::from_bytes([18; 16])),
            CancellationToken::new(),
            ReadConsistency::Primary,
            ProjectionRole::Authenticated,
        );
        canceled.cancellation().cancel();
        let call = OperationCall { operation: String::from("orders.list"), payload: Vec::new(), metadata: BTreeMap::new() };
        let error = pipeline
            .invoke(PipelineRequest::new(&canceled, &call, &invoker, &BTreeMap::new(), "GET", "/orders"))
            .await
            .expect_err("cancelled request");
        assert_eq!(error.code(), "PIPELINE_CANCELLED");
        assert!(events.lock().expect("events lock").is_empty(), "layers skipped when cancelled");
    });
}
