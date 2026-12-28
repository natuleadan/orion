//! Route-scoped error recovery precedence.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, CorrelationId, DomainError, ErrorKind,
    OperationCall, OperationInvoker, OperationOutput, ProjectionRole, ReadConsistency, TenantScope,
    Uuid,
};
use orion_server::{ErrorRecoverer, Pipeline, PipelineRequest, RoutePolicy, RouteTable};

fn context() -> CallContext {
    CallContext::new(
        TenantScope::Global,
        CorrelationId::new(Uuid::from_bytes([11; 16])),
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
        .expect("runtime")
        .block_on(f);
}

#[derive(Debug)]
struct Failing {
    calls: Arc<AtomicU32>,
}

impl OperationInvoker for Failing {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {
            Err(DomainError::new(ErrorKind::Internal, "INVOKER_FAILURE", "operation failed"))
        })
    }
}

#[derive(Debug)]
struct EchoOk {
    calls: Arc<AtomicU32>,
}

impl OperationInvoker for EchoOk {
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
struct RouteRecover {
    status: u16,
    payload: &'static [u8],
    calls: Arc<AtomicU32>,
}

impl ErrorRecoverer for RouteRecover {
    fn try_recover<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _error: &'a DomainError,
    ) -> BoxFuture<'a, Option<OperationOutput>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            Some(OperationOutput {
                status: self.status,
                payload: self.payload.to_vec(),
                metadata: BTreeMap::new(),
            })
        })
    }
}

#[test]
fn route_recoverer_wins_over_global_and_transforms_body_and_status() {
    run(async {
        let empty = BTreeMap::new();
        let ctx = context();
        let calls = Arc::new(AtomicU32::new(0));
        let route_recover_calls = Arc::new(AtomicU32::new(0));
        let global_recover_calls = Arc::new(AtomicU32::new(0));
        let invoker = Failing { calls: Arc::clone(&calls) };
        let table = RouteTable::new()
            .group(
                "orders",
                RoutePolicy::new().with_error_recoverer(Arc::new(RouteRecover {
                    status: 202,
                    payload: b"route",
                    calls: Arc::clone(&route_recover_calls),
                })),
            )
            .route("/orders", "orders");
        let mut pipeline = Pipeline::new()
            .with_route_table(table)
            .with_error_recoverer(Arc::new(RouteRecover {
                status: 418,
                payload: b"global",
                calls: Arc::clone(&global_recover_calls),
            }));
        let call = mk_call("orders.create", b"{}");
        let out = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &invoker, &empty, "POST", "/orders"))
            .await
            .expect("route recoverer recovers");
        assert_eq!(out.status, 202, "route status wins");
        assert_eq!(out.payload, b"route", "route body wins");
        assert_eq!(calls.load(Ordering::SeqCst), 1, "handler ran once");
        assert_eq!(route_recover_calls.load(Ordering::SeqCst), 1, "route recoverer ran once");
        assert_eq!(global_recover_calls.load(Ordering::SeqCst), 0, "global recoverer not invoked");
    });
}

#[test]
fn route_recoverer_handles_pre_handler_validation_without_global() {
    use orion_contracts::{
        Constraint, FieldDescriptor, Presence, PrimitiveKind, SchemaDescriptor, SchemaNode,
        Sensitivity, UnknownFieldsPolicy,
    };

    static STR: SchemaNode = SchemaNode::Primitive(PrimitiveKind::Str);
    static FIELDS: &[FieldDescriptor] = &[FieldDescriptor {
        name: "name",
        alias: None,
        schema: &STR,
        presence: Presence::Required,
        sensitivity: Sensitivity::Normal,
        constraints: &[Constraint::NonBlank],
        default_value: None,
        min_role: ProjectionRole::Public,
    }];
    static BODY_SCHEMA: SchemaDescriptor = SchemaDescriptor {
        name: "RouteOrder",
        unknown_fields: UnknownFieldsPolicy::Reject,
        fields: FIELDS,
    };

    run(async {
        let empty = BTreeMap::new();
        let ctx = context();
        let calls = Arc::new(AtomicU32::new(0));
        let route_recover_calls = Arc::new(AtomicU32::new(0));
        let invoker = EchoOk { calls: Arc::clone(&calls) };
        let table = RouteTable::new()
            .group(
                "orders",
                RoutePolicy::new()
                    .with_body_schema(&BODY_SCHEMA)
                    .with_error_recoverer(Arc::new(RouteRecover {
                        status: 200,
                        payload: b"recovered",
                        calls: Arc::clone(&route_recover_calls),
                    })),
            )
            .route("/orders", "orders");
        let mut pipeline = Pipeline::new().with_route_table(table);
        let call = mk_call("orders.create", br#"{"name":" "}"#);
        let out = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &invoker, &empty, "POST", "/orders"))
            .await
            .expect("pre-handler validation recovered by route recoverer");
        assert_eq!(out.status, 200);
        assert_eq!(out.payload, b"recovered");
        assert_eq!(calls.load(Ordering::SeqCst), 0, "handler never runs on schema rejection");
        assert_eq!(route_recover_calls.load(Ordering::SeqCst), 1, "route recoverer handled rejection");
    });
}
