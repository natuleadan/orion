//! Egress output projection through the route output schema.

use std::collections::BTreeMap;

use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, CorrelationId, DomainError, FieldDescriptor,
    OperationCall, OperationInvoker, OperationOutput, Presence, PrimitiveKind, ProjectionRole,
    ReadConsistency, SchemaDescriptor, SchemaNode, Sensitivity, TenantScope,
    UnknownFieldsPolicy, Uuid,
};
use orion_facade::route_policies::{RoutePolicy, RouteTable};
use orion_facade::{Pipeline, PipelineRequest};

static STR: SchemaNode = SchemaNode::Primitive(PrimitiveKind::Str);
static FIELDS: &[FieldDescriptor] = &[
    FieldDescriptor {
        name: "name",
        alias: None,
        schema: &STR,
        presence: Presence::Required,
        sensitivity: Sensitivity::Normal,
        constraints: &[],
        default_value: None,
        min_role: ProjectionRole::Public,
    },
    FieldDescriptor {
        name: "email",
        alias: None,
        schema: &STR,
        presence: Presence::Required,
        sensitivity: Sensitivity::Normal,
        constraints: &[],
        default_value: None,
        min_role: ProjectionRole::Authenticated,
    },
    FieldDescriptor {
        name: "token",
        alias: None,
        schema: &STR,
        presence: Presence::Required,
        sensitivity: Sensitivity::Secret,
        constraints: &[],
        default_value: None,
        min_role: ProjectionRole::Admin,
    },
];
static DTO: SchemaDescriptor =
    SchemaDescriptor { name: "Session", unknown_fields: UnknownFieldsPolicy::Reject, fields: FIELDS };

#[derive(Debug)]
struct FixedInvoker(&'static [u8]);

impl OperationInvoker for FixedInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        let payload = self.0.to_vec();
        Box::pin(async move {
            Ok(OperationOutput { status: 200, payload, metadata: BTreeMap::new() })
        })
    }
}

fn context(role: ProjectionRole) -> CallContext {
    CallContext::new(
        TenantScope::Global,
        CorrelationId::new(Uuid::from_bytes([5; 16])),
        CancellationToken::new(),
        ReadConsistency::Primary,
        role,
    )
}

fn run<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(future)
}

fn project_table() -> RouteTable {
    RouteTable::new()
        .group("api", RoutePolicy::new().with_output_schema(&DTO))
        .route("/orders", "api")
}

const FULL_PAYLOAD: &[u8] =
    br#"{"name":"amy","email":"a@example.test","token":"s3cr3t","undeclared":"leak"}"#;

#[test]
fn output_schema_projects_by_role_and_drops_undeclared_fields() {
    run(async {
        let empty = BTreeMap::new();
        let call = OperationCall {
            operation: String::from("orders.get"),
            payload: b"{}".to_vec(),
            metadata: BTreeMap::new(),
        };

        // Secret-sensitivity fields never cross, even for Admin.
        let cases = [
            (ProjectionRole::Public, r#"{"name":"amy"}"#),
            (ProjectionRole::Authenticated, r#"{"email":"a@example.test","name":"amy"}"#),
            (ProjectionRole::Admin, r#"{"email":"a@example.test","name":"amy"}"#),
        ];
        for (role, expected) in cases {
            let mut pipeline =
                Pipeline::new().with_route_table(project_table());
            let out = pipeline
                .invoke(PipelineRequest::new(
                    &context(role),
                    &call,
                    &FixedInvoker(FULL_PAYLOAD),
                    &empty,
                    "GET",
                    "/orders",
                ))
                .await
                .expect("projected output");
            assert_eq!(out.payload.as_slice(), expected.as_bytes(), "role {role:?}");
            assert!(!out.payload.windows(9).any(|w| w == b"undeclared"), "undeclared never crosses");
        }
    });
}

#[test]
fn declared_output_schema_fails_closed_on_non_json_payload() {
    run(async {
        let empty = BTreeMap::new();
        let call = OperationCall {
            operation: String::from("orders.get"),
            payload: b"{}".to_vec(),
            metadata: BTreeMap::new(),
        };
        let mut pipeline = Pipeline::new().with_route_table(project_table());
        let err = pipeline
            .invoke(PipelineRequest::new(
                &context(ProjectionRole::Admin),
                &call,
                &FixedInvoker(b"not json"),
                &empty,
                "GET",
                "/orders",
            ))
            .await
            .expect_err("non-JSON payload under a declared schema fails closed");
        assert_eq!(err.code(), "EGRESS_PROJECTION_FAILED");
    });
}

#[test]
fn routes_without_output_schema_pass_payloads_through_untouched() {
    run(async {
        let empty = BTreeMap::new();
        let call = OperationCall {
            operation: String::from("orders.get"),
            payload: b"{}".to_vec(),
            metadata: BTreeMap::new(),
        };
        let table = RouteTable::new().group("api", RoutePolicy::new()).route("/orders", "api");
        let mut pipeline = Pipeline::new().with_route_table(table);
        let out = pipeline
            .invoke(PipelineRequest::new(
                &context(ProjectionRole::Public),
                &call,
                &FixedInvoker(b"plain text payload"),
                &empty,
                "GET",
                "/orders",
            ))
            .await
            .expect("unprojected pass-through");
        assert_eq!(out.payload, b"plain text payload");
    });
}
