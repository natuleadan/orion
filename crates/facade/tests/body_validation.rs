//! Route body-schema validation through the pipeline.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, CorrelationId, DomainError, OperationCall,
    OperationInvoker, OperationOutput, ProjectionRole, ReadConsistency, TenantScope, Uuid,
};
use orion_facade::{Pipeline, PipelineRequest, RoutePolicy, RouteTable};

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
        .expect("runtime")
        .block_on(f);
}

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
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            Ok(OperationOutput { status: 200, payload: call.payload, metadata: BTreeMap::new() })
        })
    }
}

#[test]
fn route_body_schema_rejects_before_handler_and_passes_valid() {
    use orion_contracts::{
        Constraint, FieldDescriptor, Presence, PrimitiveKind, ProjectionRole, SchemaDescriptor,
        SchemaNode, Sensitivity, UnknownFieldsPolicy,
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
        name: "CreateOrder",
        unknown_fields: UnknownFieldsPolicy::Reject,
        fields: FIELDS,
    };


    run(async {
        let empty: BTreeMap<String, String> = BTreeMap::new();
        let ctx = context();
        let invoker = Counting { calls: std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0)) };
        let calls = std::sync::Arc::clone(&invoker.calls);
        let table = RouteTable::new()
            .group("orders", RoutePolicy::new().with_body_schema(&BODY_SCHEMA))
            .route("/orders", "orders");
        let mut pipeline = Pipeline::new().with_route_table(table);

        let blank = mk_call("orders.create", br#"{"name":" "}"#);
        let err = pipeline
            .invoke(PipelineRequest::new(&ctx, &blank, &invoker, &empty, "POST", "/orders"))
            .await
            .expect_err("blank name violates NonBlank");
        assert_eq!(err.code(), "CONSTRAINT_NON_BLANK");
        assert_eq!(err.kind().http_status(), 422);
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0, "handler never runs");

        let valid = mk_call("orders.create", br#"{"name":"amy"}"#);
        pipeline
            .invoke(PipelineRequest::new(&ctx, &valid, &invoker, &empty, "POST", "/orders"))
            .await
            .expect("valid body reaches the handler");
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    });
}

#[test]
fn invalid_body_never_claims_the_idempotency_lease() {
    use orion_contracts::{
        Constraint, FieldDescriptor, Presence, PrimitiveKind, ProjectionRole, SchemaDescriptor,
        SchemaNode, Sensitivity, UnknownFieldsPolicy,
    };
    use orion_facade::PipelineRequest as Req;
    use orion_resilience::IdempotencyGuard;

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
    static SCHEMA: SchemaDescriptor = SchemaDescriptor {
        name: "CreateOrder",
        unknown_fields: UnknownFieldsPolicy::Reject,
        fields: FIELDS,
    };

    run(async {
        let empty: BTreeMap<String, String> = BTreeMap::new();
        let ctx = context();
        let invoker = Counting { calls: Arc::new(AtomicU32::new(0)) };
        let calls = Arc::clone(&invoker.calls);
        let table = RouteTable::new()
            .group("orders", RoutePolicy::new().with_body_schema(&SCHEMA))
            .route("/orders", "orders");
        let mut pipeline = Pipeline::new()
            .with_route_table(table)
            .with_idempotency(IdempotencyGuard::new(60_000));

        for attempt in 0..2 {
            let invalid = mk_call("orders.create", br#"{"name":" "}"#);
            let err = pipeline
                .invoke(Req::new(&ctx, &invalid, &invoker, &empty, "POST", "/orders"))
                .await
                .expect_err("invalid body rejected");
            assert_eq!(
                err.code(),
                "CONSTRAINT_NON_BLANK",
                "attempt {attempt} still validates (lease not poisoned)"
            );
        }
        assert_eq!(calls.load(Ordering::SeqCst), 0, "handler never ran for invalid bodies");

        let valid = mk_call("orders.create", br#"{"name":"amy"}"#);
        pipeline
            .invoke(Req::new(&ctx, &valid, &invoker, &empty, "POST", "/orders"))
            .await
            .expect("valid body reaches the handler after invalid attempts");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    });
}

#[test]
fn route_query_and_form_schemas_reject_before_the_handler() {
    use orion_contracts::{
        FieldDescriptor, Presence, PrimitiveKind, ProjectionRole, SchemaDescriptor, SchemaNode,
        Sensitivity, UnknownFieldsPolicy,
    };

    static STR: SchemaNode = SchemaNode::Primitive(PrimitiveKind::Str);
    static QUERY_FIELDS: &[FieldDescriptor] = &[FieldDescriptor {
        name: "mode",
        alias: Some("m"),
        schema: &STR,
        presence: Presence::Required,
        sensitivity: Sensitivity::Normal,
        constraints: &[],
        default_value: None,
        min_role: ProjectionRole::Public,
    }];
    static QUERY_SCHEMA: SchemaDescriptor = SchemaDescriptor {
        name: "Query",
        unknown_fields: UnknownFieldsPolicy::Ignore,
        fields: QUERY_FIELDS,
    };
    static FORM_FIELDS: &[FieldDescriptor] = &[FieldDescriptor {
        name: "name",
        alias: None,
        schema: &STR,
        presence: Presence::Required,
        sensitivity: Sensitivity::Normal,
        constraints: &[],
        default_value: None,
        min_role: ProjectionRole::Public,
    }];
    static FORM_SCHEMA: SchemaDescriptor = SchemaDescriptor {
        name: "Form",
        unknown_fields: UnknownFieldsPolicy::Ignore,
        fields: FORM_FIELDS,
    };

    run(async {
        let counting = Counting { calls: Arc::new(AtomicU32::new(0)) };
        let calls = Arc::clone(&counting.calls);
        let table = RouteTable::new()
            .group(
                "checked",
                RoutePolicy::new().with_query_schema(&QUERY_SCHEMA).with_form_schema(&FORM_SCHEMA),
            )
            .route("/orders", "checked");
        let ctx = context();
        let form_headers = BTreeMap::from([(
            String::from("content-type"),
            String::from("application/x-www-form-urlencoded"),
        )]);

        // Missing required query field: rejected, handler never runs.
        let mut pipeline = Pipeline::new().with_route_table(table.clone());
        let call = mk_call("orders.create", b"name=amy");
        let req = PipelineRequest::new(&ctx, &call, &counting, &form_headers, "POST", "/orders")
            .with_query("other=1");
        assert!(pipeline.invoke(req).await.is_err(), "missing required query field rejects");
        assert_eq!(calls.load(Ordering::SeqCst), 0, "handler untouched on query rejection");

        // Valid query but invalid form body: still rejected pre-handler.
        let mut pipeline = Pipeline::new().with_route_table(table.clone());
        let call = mk_call("orders.create", b"other=1");
        let req = PipelineRequest::new(&ctx, &call, &counting, &form_headers, "POST", "/orders")
            .with_query("mode=strict");
        assert!(pipeline.invoke(req).await.is_err(), "missing required form field rejects");
        assert_eq!(calls.load(Ordering::SeqCst), 0, "handler untouched on form rejection");

        // Both valid: handler runs exactly once.
        let mut pipeline = Pipeline::new().with_route_table(table);
        let call = mk_call("orders.create", b"name=amy");
        let req = PipelineRequest::new(&ctx, &call, &counting, &form_headers, "POST", "/orders")
            .with_query("mode=strict");
        pipeline.invoke(req).await.expect("valid query and form pass");
        assert_eq!(calls.load(Ordering::SeqCst), 1, "handler ran once for the valid call");
    });
}

#[test]
fn query_and_form_duplicates_reject_after_decode_and_form_needs_ct() {
    use orion_contracts::{
        FieldDescriptor, Presence, PrimitiveKind, ProjectionRole, SchemaDescriptor, SchemaNode,
        Sensitivity, UnknownFieldsPolicy,
    };

    static STR: SchemaNode = SchemaNode::Primitive(PrimitiveKind::Str);
    static QUERY_FIELDS: &[FieldDescriptor] = &[FieldDescriptor {
        name: "mode",
        alias: Some("m"),
        schema: &STR,
        presence: Presence::Required,
        sensitivity: Sensitivity::Normal,
        constraints: &[],
        default_value: None,
        min_role: ProjectionRole::Public,
    }];
    static QUERY_SCHEMA: SchemaDescriptor = SchemaDescriptor {
        name: "Query",
        unknown_fields: UnknownFieldsPolicy::Ignore,
        fields: QUERY_FIELDS,
    };
    static FORM_FIELDS: &[FieldDescriptor] = &[FieldDescriptor {
        name: "name",
        alias: None,
        schema: &STR,
        presence: Presence::Required,
        sensitivity: Sensitivity::Normal,
        constraints: &[],
        default_value: None,
        min_role: ProjectionRole::Public,
    }];
    static FORM_SCHEMA: SchemaDescriptor = SchemaDescriptor {
        name: "Form",
        unknown_fields: UnknownFieldsPolicy::Ignore,
        fields: FORM_FIELDS,
    };

    run(async {
        let counting = Counting { calls: Arc::new(AtomicU32::new(0)) };
        let calls = Arc::clone(&counting.calls);
        let table = RouteTable::new()
            .group(
                "checked",
                RoutePolicy::new().with_query_schema(&QUERY_SCHEMA).with_form_schema(&FORM_SCHEMA),
            )
            .route("/orders", "checked");
        let ctx = context();
        let empty: BTreeMap<String, String> = BTreeMap::new();
        let form_headers = BTreeMap::from([(
            String::from("content-type"),
            String::from("application/x-www-form-urlencoded"),
        )]);
        let call = mk_call("orders.create", b"name=amy");

        let mut pipeline = Pipeline::new().with_route_table(table.clone());
        let req = PipelineRequest::new(&ctx, &call, &counting, &form_headers, "POST", "/orders")
            .with_query("mode=a&mode=b");
        let err = pipeline.invoke(req).await.expect_err("raw duplicate query rejects");
        assert_eq!(err.code(), "VALIDATION_DUPLICATE_PARAM", "raw duplicate code");
        assert_eq!(err.kind().http_status(), 422, "facade validation taxonomy is 422");
        assert_eq!(calls.load(Ordering::SeqCst), 0, "handler untouched on raw duplicate");

        let mut pipeline = Pipeline::new().with_route_table(table.clone());
        let req = PipelineRequest::new(&ctx, &call, &counting, &form_headers, "POST", "/orders")
            .with_query("%6dode=a&mode=b");
        let err = pipeline.invoke(req).await.expect_err("encoded duplicate query rejects");
        assert_eq!(err.code(), "VALIDATION_DUPLICATE_PARAM", "encoded duplicate code");
        assert_eq!(calls.load(Ordering::SeqCst), 0, "handler untouched on encoded duplicate");

        let mut pipeline = Pipeline::new().with_route_table(table.clone());
        let req = PipelineRequest::new(&ctx, &call, &counting, &empty, "POST", "/orders")
            .with_query("mode=strict");
        let err = pipeline.invoke(req).await.expect_err("form mutation without form content type rejects");
        assert_eq!(err.code(), "VALIDATION_CONTENT_TYPE", "missing form content type code");
        assert_eq!(err.kind().http_status(), 415, "form mutation requires form content type");
        assert_eq!(calls.load(Ordering::SeqCst), 0, "handler untouched on missing content type");

        let mut pipeline = Pipeline::new().with_route_table(table.clone());
        let req = PipelineRequest::new(&ctx, &call, &counting, &form_headers, "POST", "/orders")
            .with_query("mode=a&m=b");
        let err = pipeline.invoke(req).await.expect_err("name plus alias duplicate rejects");
        assert_eq!(err.code(), "VALIDATION_DUPLICATE_PARAM", "name-alias duplicate code");
        assert_eq!(calls.load(Ordering::SeqCst), 0, "handler untouched on name-alias duplicate");

        let mut pipeline = Pipeline::new().with_route_table(table.clone());
        let dup_form = mk_call("orders.create", b"name=a&name=b");
        let req = PipelineRequest::new(&ctx, &dup_form, &counting, &form_headers, "POST", "/orders")
            .with_query("mode=strict");
        let err = pipeline.invoke(req).await.expect_err("duplicate form field rejects");
        assert_eq!(err.code(), "VALIDATION_DUPLICATE_PARAM", "duplicate form code");
        assert_eq!(calls.load(Ordering::SeqCst), 0, "handler untouched on duplicate form");

        let mut pipeline = Pipeline::new().with_route_table(table);
        let req = PipelineRequest::new(&ctx, &call, &counting, &form_headers, "POST", "/orders")
            .with_query("mode=strict");
        pipeline.invoke(req).await.expect("valid query and form pass");
        assert_eq!(calls.load(Ordering::SeqCst), 1, "handler ran once for the valid call");
    });
}

#[test]
fn body_schema_rejects_present_non_json_content_type_with_415() {
    use orion_contracts::{
        FieldDescriptor, Presence, PrimitiveKind, ProjectionRole, SchemaDescriptor, SchemaNode,
        Sensitivity, UnknownFieldsPolicy,
    };

    static STR: SchemaNode = SchemaNode::Primitive(PrimitiveKind::Str);
    static FIELDS: &[FieldDescriptor] = &[FieldDescriptor {
        name: "name",
        alias: None,
        schema: &STR,
        presence: Presence::Required,
        sensitivity: Sensitivity::Normal,
        constraints: &[],
        default_value: None,
        min_role: ProjectionRole::Public,
    }];
    static SCHEMA: SchemaDescriptor = SchemaDescriptor {
        name: "CreateOrder",
        unknown_fields: UnknownFieldsPolicy::Reject,
        fields: FIELDS,
    };

    run(async {
        let ctx = context();
        let invoker = Counting { calls: Arc::new(AtomicU32::new(0)) };
        let calls = Arc::clone(&invoker.calls);
        let table = RouteTable::new()
            .group("orders", RoutePolicy::new().with_body_schema(&SCHEMA))
            .route("/orders", "orders");
        let call = mk_call("orders.create", br#"{"name":"amy"}"#);
        for (label, headers) in [
            ("text/plain", BTreeMap::from([(String::from("content-type"), String::from("text/plain"))])),
            ("form", BTreeMap::from([(String::from("Content-Type"), String::from("application/x-www-form-urlencoded"))])),
        ] {
            let mut pipeline = Pipeline::new().with_route_table(table.clone());
            let err = pipeline
                .invoke(PipelineRequest::new(&ctx, &call, &invoker, &headers, "POST", "/orders"))
                .await
                .expect_err("present non-JSON media type rejected");
            assert_eq!(err.kind().http_status(), 415, "{label} answers 415");
            assert_eq!(err.code(), "VALIDATION_BODY_MEDIA_TYPE", "{label} media-type code");
        }
        assert_eq!(calls.load(Ordering::SeqCst), 0, "handler never runs on 415");
        for headers in [
            BTreeMap::new(),
            BTreeMap::from([(String::from("content-type"), String::from("application/json; charset=utf-8"))]),
            BTreeMap::from([(String::from("content-type"), String::from("application/vnd.orders+json"))]),
        ] {
            let mut pipeline = Pipeline::new().with_route_table(table.clone());
            pipeline
                .invoke(PipelineRequest::new(&ctx, &call, &invoker, &headers, "POST", "/orders"))
                .await
                .expect("absent or JSON media type keeps the lenient path");
        }
        assert_eq!(calls.load(Ordering::SeqCst), 3, "handler ran for every accepted media type");
    });
}
