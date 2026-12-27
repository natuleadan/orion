//! Contract order: declarative validation rejects before interceptor unwinding.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, CorrelationId, DomainError, OperationCall,
    OperationInvoker, OperationOutput, ProjectionRole, ReadConsistency, TenantScope, Uuid,
};
use orion_server::{InvocationInterceptor, Pipeline, PipelineRequest, RoutePolicy, RouteTable};

fn context() -> CallContext {
    CallContext::new(
        TenantScope::Global,
        CorrelationId::new(Uuid::from_bytes([19; 16])),
        CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Authenticated,
    )
}

#[derive(Debug)]
struct OrderSpy {
    events: Arc<Mutex<Vec<&'static str>>>,
}

impl InvocationInterceptor for OrderSpy {
    fn before<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _call: &'a OperationCall,
        _headers: &'a BTreeMap<String, String>,
    ) -> BoxFuture<'a, Result<orion_server::InterceptDecision, DomainError>> {
        self.events.lock().expect("events lock").push("before");
        Box::pin(async { Ok(orion_server::InterceptDecision::Continue) })
    }

    fn after<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _call: &'a OperationCall,
        _headers: &'a BTreeMap<String, String>,
        _outcome: &'a mut Result<OperationOutput, DomainError>,
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        self.events.lock().expect("events lock").push("after");
        Box::pin(async { Ok(()) })
    }
}

#[derive(Debug)]
struct EchoInvoker;

impl OperationInvoker for EchoInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            Ok(OperationOutput { status: 200, payload: call.payload, metadata: BTreeMap::new() })
        })
    }
}

#[test]
fn schema_validation_rejects_before_interceptor_chain() {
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
        name: "OrderBody",
        unknown_fields: UnknownFieldsPolicy::Reject,
        fields: FIELDS,
    };

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let events = Arc::new(Mutex::new(Vec::new()));
        let table = RouteTable::new()
            .group("orders", RoutePolicy::new().with_body_schema(&BODY_SCHEMA))
            .route("/orders", "orders");
        let mut pipeline = Pipeline::new()
            .with_route_table(table)
            .with_interceptor(Arc::new(OrderSpy { events: Arc::clone(&events) }));
        let ctx = context();
        let headers = BTreeMap::new();

        let invalid = OperationCall {
            operation: String::from("orders.create"),
            payload: br#"{"name":" "}"#.to_vec(),
            metadata: BTreeMap::new(),
        };
        let error = pipeline
            .invoke(PipelineRequest::new(&ctx, &invalid, &EchoInvoker, &headers, "POST", "/orders"))
            .await
            .expect_err("schema rejects blank name");
        assert_eq!(error.code(), "CONSTRAINT_NON_BLANK");
        assert!(events.lock().expect("events lock").is_empty(), "rejection avoids interceptor before/after");

        let valid = OperationCall {
            operation: String::from("orders.create"),
            payload: br#"{"name":"amy"}"#.to_vec(),
            metadata: BTreeMap::new(),
        };
        pipeline
            .invoke(PipelineRequest::new(&ctx, &valid, &EchoInvoker, &headers, "POST", "/orders"))
            .await
            .expect("valid body runs handler");
        assert_eq!(*events.lock().expect("events lock"), vec!["before", "after"], "valid body unwinds interceptor");
    });
}
