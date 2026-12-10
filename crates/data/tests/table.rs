//! Integration tests for the typed table helper over the in-memory driver.

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use orion_contracts::{
    CallContext, CancellationToken, CorrelationId, DomainError, ErrorKind, FieldDescriptor,
    Presence, PrimitiveKind, ProjectionRole, ReadConsistency, SchemaDescriptor, SchemaNode,
    Sensitivity, TenantScope, UnknownFieldsPolicy, Uuid,
};
use orion_data::{
    CrudOperation, CrudPolicy, DataValue, DriverRow, GenericInMemoryDriver,
    QuerySpec, TableContract, TableRow, TypedTable,
};

mod common;

use common::SpinFactory;

fn poll_once<F: Future>(fut: F) -> F::Output {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let pinned = pin!(fut);
    match pinned.poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("in-memory future unexpectedly yielded Pending"),
    }
}

static STR_NODE: SchemaNode = SchemaNode::Primitive(PrimitiveKind::Str);
static I64_NODE: SchemaNode = SchemaNode::Primitive(PrimitiveKind::I64);
static LINK_FIELDS: [FieldDescriptor; 3] = [
    FieldDescriptor {
        name: "id",
        alias: None,
        schema: &I64_NODE,
        presence: Presence::Required,
        sensitivity: Sensitivity::Normal,
        constraints: &[],
        default_value: None,
        min_role: ProjectionRole::Public,
    },
    FieldDescriptor {
        name: "short_code",
        alias: None,
        schema: &STR_NODE,
        presence: Presence::Required,
        sensitivity: Sensitivity::Normal,
        constraints: &[],
        default_value: None,
        min_role: ProjectionRole::Public,
    },
    FieldDescriptor {
        name: "target_url",
        alias: None,
        schema: &STR_NODE,
        presence: Presence::Required,
        sensitivity: Sensitivity::Normal,
        constraints: &[],
        default_value: None,
        min_role: ProjectionRole::Public,
    },
];
static LINK_SCHEMA: SchemaDescriptor = SchemaDescriptor {
    name: "links",
    unknown_fields: UnknownFieldsPolicy::Reject,
    fields: &LINK_FIELDS,
};

#[derive(Debug, Clone, PartialEq, Eq)]
struct Link {
    id: i64,
    short_code: String,
    target_url: String,
}

fn link_contract(policy: CrudPolicy) -> TableContract {
    TableContract {
        table_name: "links".to_owned(),
        schema: SchemaNode::Object(&LINK_SCHEMA),
        allowed_columns: vec!["id".to_owned(), "short_code".to_owned(), "target_url".to_owned()],
        soft_delete: true,
        audit_log: true,
        crud_policy: policy,
    }
}

fn hard_link_contract(policy: CrudPolicy) -> TableContract {
    let mut contract = link_contract(policy);
    contract.soft_delete = false;
    contract
}

fn missing(column: &str) -> DomainError {
    DomainError::with_owned_message(
        ErrorKind::InvalidInput,
        "ORION_DATA_ROW_MISSING_COLUMN",
        format!("row is missing column {column}"),
    )
}

impl TableRow for Link {
    fn contract() -> TableContract {
        link_contract(CrudPolicy::all())
    }

    fn to_row(&self) -> DriverRow {
        let mut row = DriverRow::new();
        row.insert("id".to_owned(), DataValue::I64(self.id));
        row.insert("short_code".to_owned(), DataValue::Text(self.short_code.clone()));
        row.insert("target_url".to_owned(), DataValue::Text(self.target_url.clone()));
        row
    }

    fn from_row(row: &DriverRow) -> Result<Self, DomainError> {
        let id = match row.get("id") {
            Some(DataValue::I64(value)) => *value,
            _ => return Err(missing("id")),
        };
        let short_code = match row.get("short_code") {
            Some(DataValue::Text(value)) => value.clone(),
            _ => return Err(missing("short_code")),
        };
        let target_url = match row.get("target_url") {
            Some(DataValue::Text(value)) => value.clone(),
            _ => return Err(missing("target_url")),
        };
        Ok(Link { id, short_code, target_url })
    }

    fn id_value(&self) -> DataValue {
        DataValue::I64(self.id)
    }
}

static KEY_FIELDS: [FieldDescriptor; 2] = [
    FieldDescriptor {
        name: "key_id",
        alias: None,
        schema: &I64_NODE,
        presence: Presence::Required,
        sensitivity: Sensitivity::Normal,
        constraints: &[],
        default_value: None,
        min_role: ProjectionRole::Public,
    },
    FieldDescriptor {
        name: "label",
        alias: None,
        schema: &STR_NODE,
        presence: Presence::Required,
        sensitivity: Sensitivity::Normal,
        constraints: &[],
        default_value: None,
        min_role: ProjectionRole::Public,
    },
];
static KEY_SCHEMA: SchemaDescriptor = SchemaDescriptor {
    name: "api_keys",
    unknown_fields: UnknownFieldsPolicy::Reject,
    fields: &KEY_FIELDS,
};

#[derive(Debug, Clone, PartialEq, Eq)]
struct ApiKeyToken {
    key_id: i64,
    label: String,
}

impl TableRow for ApiKeyToken {
    fn contract() -> TableContract {
        TableContract {
            table_name: "api_keys".to_owned(),
            schema: SchemaNode::Object(&KEY_SCHEMA),
            allowed_columns: vec!["key_id".to_owned(), "label".to_owned()],
            soft_delete: true,
            audit_log: true,
            crud_policy: CrudPolicy::all(),
        }
    }

    fn to_row(&self) -> DriverRow {
        let mut row = DriverRow::new();
        row.insert("key_id".to_owned(), DataValue::I64(self.key_id));
        row.insert("label".to_owned(), DataValue::Text(self.label.clone()));
        row
    }

    fn from_row(row: &DriverRow) -> Result<Self, DomainError> {
        let key_id = match row.get("key_id") {
            Some(DataValue::I64(value)) => *value,
            _ => return Err(missing("key_id")),
        };
        let label = match row.get("label") {
            Some(DataValue::Text(value)) => value.clone(),
            _ => return Err(missing("label")),
        };
        Ok(ApiKeyToken { key_id, label })
    }

    fn id_column() -> &'static str {
        "key_id"
    }

    fn id_value(&self) -> DataValue {
        DataValue::I64(self.key_id)
    }
}

type TestDriver = GenericInMemoryDriver<SpinFactory>;

fn ctx(role: ProjectionRole) -> CallContext {
    ctx_with_token(TenantScope::Global, role, CancellationToken::new())
}

fn ctx_tenant(role: ProjectionRole, tenant: [u8; 16]) -> CallContext {
    ctx_with_token(
        TenantScope::Tenant(Uuid::from_bytes(tenant)),
        role,
        CancellationToken::new(),
    )
}

fn ctx_with_token(
    tenant: TenantScope,
    role: ProjectionRole,
    token: CancellationToken,
) -> CallContext {
    CallContext::new(
        tenant,
        CorrelationId::new(Uuid::from_bytes([9; 16])),
        token,
        ReadConsistency::Primary,
        role,
    )
}

fn sample_link() -> Link {
    Link { id: 1, short_code: "abc".to_owned(), target_url: "https://example.com".to_owned() }
}

#[test]
fn insert_then_get_by_round_trips() {
    let driver = TestDriver::new();
    let table = TypedTable::<Link, _>::new(driver);
    let context = ctx(ProjectionRole::Authenticated);
    poll_once(table.insert(&context, &sample_link())).expect("insert");
    let found = poll_once(table.get_by(&context, "short_code", "abc"))
        .expect("query")
        .expect("row present");
    assert_eq!(found, sample_link());
    assert!(
        poll_once(table.get_by(&context, "short_code", "missing")).expect("query").is_none(),
        "unknown code yields None"
    );
    let listed = poll_once(table.list(&context, &QuerySpec::new(10, 0))).expect("list");
    assert_eq!(listed, vec![sample_link()]);
    let audit = table.driver().audit_snapshot().expect("audit snapshot");
    assert!(audit.iter().any(|entry| entry == "insert:links:1"), "audit entries: {audit:?}");
}

#[test]
fn update_by_id_replaces_the_row() {
    let driver = TestDriver::new();
    let table = TypedTable::<Link, _>::new(driver);
    let context = ctx(ProjectionRole::Authenticated);
    poll_once(table.insert(&context, &sample_link())).expect("insert");
    let mut updated = sample_link();
    updated.target_url = "https://example.org".to_owned();
    poll_once(table.update_by_id(&context, &updated)).expect("update");
    let found = poll_once(table.get_by(&context, "id", "1"))
        .expect("query")
        .expect("row present");
    assert_eq!(found.target_url, "https://example.org");
    let audit = table.driver().audit_snapshot().expect("audit snapshot");
    assert!(audit.iter().any(|entry| entry == "update:links:1"), "audit entries: {audit:?}");
    let missing = poll_once(
        table.update_by_id(&context, &Link { id: 999, ..sample_link() }),
    )
    .expect_err("updating a missing row must fail");
    assert_eq!(missing.kind(), ErrorKind::NotFound);
}

#[test]
fn soft_delete_hides_row_from_authenticated_but_not_admin_with_deleted() {
    let driver = TestDriver::new();
    let table = TypedTable::<Link, _>::new(driver);
    let context = ctx(ProjectionRole::Authenticated);
    poll_once(table.insert(&context, &sample_link())).expect("insert");
    let deleted = poll_once(table.delete_by_id(&context, &DataValue::I64(1), 5_000))
        .expect("soft delete");
    assert_eq!(deleted, 1);
    assert!(
        poll_once(table.list(&context, &QuerySpec::new(10, 0))).expect("list").is_empty(),
        "authenticated list hides soft-deleted rows"
    );
    let admin = ctx(ProjectionRole::Admin);
    let spec = QuerySpec::new(10, 0).with_include_deleted();
    let rows = poll_once(table.list(&admin, &spec)).expect("admin list");
    assert_eq!(rows, vec![sample_link()]);
    let audit = table.driver().audit_snapshot().expect("audit snapshot");
    assert!(
        audit.iter().any(|entry| entry == "soft_delete:links:1"),
        "audit entries: {audit:?}"
    );
}

#[test]
fn hard_delete_contract_removes_row_and_writes_audit() {
    let driver = TestDriver::new();
    let contract = hard_link_contract(CrudPolicy::all());
    let table = TypedTable::<Link, _>::with_contract(driver, &contract);
    let context = ctx(ProjectionRole::Authenticated);
    poll_once(table.insert(&context, &sample_link())).expect("insert");
    let deleted = poll_once(table.delete_by_id(&context, &DataValue::I64(1), 5_000))
        .expect("hard delete");
    assert_eq!(deleted, 1);
    assert!(
        poll_once(table.list(&context, &QuerySpec::new(10, 0))).expect("list").is_empty(),
        "physically deleted row is gone for everyone"
    );
    let audit = table.driver().audit_snapshot().expect("audit snapshot");
    assert!(audit.iter().any(|entry| entry == "delete:links:1"), "audit entries: {audit:?}");
    assert!(poll_once(table.delete_by_id(&context, &DataValue::I64(1), 5_000)).is_err());
}

#[test]
fn disabled_create_policy_rejects_insert() {
    let driver = TestDriver::new();
    let read_only = CrudPolicy::from_operations(&[CrudOperation::Read]);
    let table = TypedTable::<Link, _>::with_contract(driver, &link_contract(read_only));
    let context = ctx(ProjectionRole::Authenticated);
    let err = poll_once(table.insert(&context, &sample_link())).expect_err("create disabled");
    assert_eq!(err.kind(), ErrorKind::MethodNotAllowed);
}

#[test]
fn get_by_rejects_columns_outside_the_whitelist() {
    let driver = TestDriver::new();
    let table = TypedTable::<Link, _>::new(driver);
    let context = ctx(ProjectionRole::Authenticated);
    let err = poll_once(table.get_by(&context, "password_hash", "x"))
        .expect_err("column not whitelisted");
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
    assert_eq!(err.code(), "ORION_DATA_FIELD_NOT_WHITELISTED");
}

#[test]
fn undecodable_row_fails_the_list() {
    let driver = TestDriver::new();
    let mut incomplete = DriverRow::new();
    incomplete.insert("id".to_owned(), DataValue::I64(7));
    driver.insert_row("links", incomplete).expect("seed incomplete row");
    let table = TypedTable::<Link, _>::new(driver);
    let context = ctx(ProjectionRole::Authenticated);
    let err = poll_once(table.list(&context, &QuerySpec::new(10, 0)))
        .expect_err("missing columns must fail decoding");
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
}

#[test]
fn tenant_context_cannot_mutate_or_read_other_tenants_rows() {
    let driver = TestDriver::new();
    let tenant2 = Uuid::from_bytes([2; 16]);
    let mut seeded = sample_link().to_row();
    seeded.insert("tenant_id".to_owned(), DataValue::Text(tenant2.to_string()));
    driver.insert_row("links", seeded).expect("seed other-tenant row");
    let table = TypedTable::<Link, _>::new(driver);
    let t1 = ctx_tenant(ProjectionRole::Authenticated, [1; 16]);

    let insert_err = poll_once(table.insert(&t1, &sample_link()))
        .expect_err("row without matching tenant must be rejected");
    assert_eq!(insert_err.kind(), ErrorKind::Forbidden);

    let mut hijack = sample_link();
    hijack.target_url = "https://evil.example".to_owned();
    let update_err = poll_once(table.update_by_id(&t1, &hijack))
        .expect_err("cross-tenant update must fail");
    assert_eq!(update_err.kind(), ErrorKind::NotFound);

    let delete_err = poll_once(table.delete_by_id(&t1, &DataValue::I64(1), 5_000))
        .expect_err("cross-tenant delete must fail");
    assert_eq!(delete_err.kind(), ErrorKind::NotFound);

    let global = ctx(ProjectionRole::Admin);
    let spec = QuerySpec::new(10, 0).with_include_deleted();
    let rows = poll_once(table.list(&global, &spec)).expect("global list");
    assert_eq!(rows, vec![sample_link()], "seeded row is unchanged");
}

#[test]
fn custom_id_column_round_trips_through_update_and_delete() {
    let driver = TestDriver::new();
    let table = TypedTable::<ApiKeyToken, _>::new(driver);
    let context = ctx(ProjectionRole::Authenticated);
    let token = ApiKeyToken { key_id: 5, label: "ci".to_owned() };
    poll_once(table.insert(&context, &token)).expect("insert");
    let found = poll_once(table.get_by(&context, "key_id", "5"))
        .expect("query")
        .expect("row present");
    assert_eq!(found, token);

    let mut renamed = token;
    renamed.label = "deploy".to_owned();
    poll_once(table.update_by_id(&context, &renamed)).expect("update by key_id");
    let found = poll_once(table.get_by(&context, "key_id", "5"))
        .expect("query")
        .expect("row present");
    assert_eq!(found.label, "deploy");

    let deleted = poll_once(table.delete_by_id(&context, &DataValue::I64(5), 5_000))
        .expect("soft delete by key_id");
    assert_eq!(deleted, 1);
    assert_eq!(poll_once(table.list(&context, &QuerySpec::new(10, 0))).expect("list"), vec![]);
}

