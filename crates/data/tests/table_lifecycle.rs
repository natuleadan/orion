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
    CrudOperation, CrudPolicy, DataValue, DriverKind, DriverPort, DriverRow,
    GenericInMemoryDriver, MutationPort, QuerySpec, TableContract, TableRow, TypedTable,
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


// Continued typed-table battery: disabled mutations, tenant isolation, driver guards.
#[test]
fn disabled_update_and_delete_are_rejected_by_helper_and_port() {
    let driver = TestDriver::new();
    let policy = CrudPolicy::from_operations(&[CrudOperation::Create, CrudOperation::Read]);
    let contract = link_contract(policy);
    let table = TypedTable::<Link, _>::with_contract(driver, &contract);
    let context = ctx(ProjectionRole::Authenticated);
    poll_once(table.insert(&context, &sample_link())).expect("insert allowed");
    let update_err = poll_once(table.update_by_id(&context, &sample_link()))
        .expect_err("update disabled by policy");
    assert_eq!(update_err.kind(), ErrorKind::MethodNotAllowed);
    let delete_err = poll_once(table.delete_by_id(&context, &DataValue::I64(1), 5_000))
        .expect_err("delete disabled by policy");
    assert_eq!(delete_err.kind(), ErrorKind::MethodNotAllowed);

    let read_only = link_contract(CrudPolicy::from_operations(&[CrudOperation::Read]));
    let direct_err = poll_once(table.driver().insert(&context, &read_only, sample_link().to_row()))
        .expect_err("port-level create check rejects independently");
    assert_eq!(direct_err.kind(), ErrorKind::MethodNotAllowed);
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BadKeyRow {
    name: String,
}

impl TableRow for BadKeyRow {
    fn contract() -> TableContract {
        TableContract {
            table_name: "links".to_owned(),
            schema: SchemaNode::Object(&LINK_SCHEMA),
            allowed_columns: vec!["name".to_owned()],
            soft_delete: true,
            audit_log: false,
            crud_policy: CrudPolicy::all(),
        }
    }

    fn to_row(&self) -> DriverRow {
        let mut row = DriverRow::new();
        row.insert("name".to_owned(), DataValue::Text(self.name.clone()));
        row
    }

    fn from_row(_row: &DriverRow) -> Result<Self, DomainError> {
        Ok(BadKeyRow { name: String::new() })
    }

    fn id_column() -> &'static str {
        "uuid"
    }

    fn id_value(&self) -> DataValue {
        DataValue::Text("x".to_owned())
    }
}

#[test]
fn tenant_context_cannot_hard_delete_or_replace_with_foreign_tenant_row() {
    let driver = TestDriver::new();
    let t1 = Uuid::from_bytes([1; 16]);
    let t2 = Uuid::from_bytes([2; 16]);
    let mut foreign = sample_link().to_row();
    foreign.insert("tenant_id".to_owned(), DataValue::Text(t2.to_string()));
    driver.insert_row("links", foreign).expect("seed t2 row");
    let mut own = Link { id: 2, short_code: "def".to_owned(), target_url: sample_link().target_url }.to_row();
    own.insert("tenant_id".to_owned(), DataValue::Text(t1.to_string()));
    driver.insert_row("links", own).expect("seed t1 row");

    let contract = hard_link_contract(CrudPolicy::all());
    let table = TypedTable::<Link, _>::with_contract(driver, &contract);
    let t1_ctx = ctx_tenant(ProjectionRole::Authenticated, [1; 16]);

    let delete_err = poll_once(table.delete_by_id(&t1_ctx, &DataValue::I64(1), 5_000))
        .expect_err("cross-tenant hard delete must fail");
    assert_eq!(delete_err.kind(), ErrorKind::NotFound);

    let mut replacement = sample_link().to_row();
    replacement.insert("id".to_owned(), DataValue::I64(2));
    replacement.insert("tenant_id".to_owned(), DataValue::Text(t2.to_string()));
    let replace_err = poll_once(
        table.driver().update_by_id(&t1_ctx, &contract, "id", &DataValue::I64(2), replacement),
    )
    .expect_err("replacement belonging to another tenant must fail");
    assert_eq!(replace_err.kind(), ErrorKind::Forbidden);

    let global = ctx(ProjectionRole::Admin);
    let rows = poll_once(table.list(&global, &QuerySpec::new(10, 0))).expect("global list");
    assert_eq!(rows.len(), 2, "both seeded rows are unchanged");
}

#[test]
fn id_column_outside_whitelist_is_rejected_before_driver() {
    let driver = TestDriver::new();
    let table = TypedTable::<BadKeyRow, _>::new(driver);
    let context = ctx(ProjectionRole::Authenticated);
    let row = BadKeyRow { name: "x".to_owned() };
    let update_err = poll_once(table.update_by_id(&context, &row))
        .expect_err("id column outside whitelist must fail");
    assert_eq!(update_err.kind(), ErrorKind::InvalidInput);
    assert_eq!(update_err.code(), "ORION_DATA_ID_COLUMN_NOT_ALLOWED");
    let delete_err = poll_once(table.delete_by_id(&context, &DataValue::Text("x".to_owned()), 5_000))
        .expect_err("delete by unwhitelisted id column must fail");
    assert_eq!(delete_err.code(), "ORION_DATA_ID_COLUMN_NOT_ALLOWED");
}

#[test]
fn cancelled_context_aborts_insert() {
    let driver = TestDriver::new();
    let table = TypedTable::<Link, _>::new(driver);
    let token = CancellationToken::new();
    token.cancel();
    let cancelled = ctx_with_token(TenantScope::Global, ProjectionRole::Authenticated, token);
    let err = poll_once(table.insert(&cancelled, &sample_link()))
        .expect_err("cancelled context must abort");
    assert_eq!(err.kind(), ErrorKind::Cancelled);
}

#[test]
fn batch_upsert_and_increment_round_trip() {
    let driver = TestDriver::new();
    let table = TypedTable::new(driver);
    let ctx = ctx(ProjectionRole::Authenticated);

    let rows = vec![
        Link { id: 1, short_code: "a".to_string(), target_url: "https://a.test".to_string() },
        Link { id: 2, short_code: "b".to_string(), target_url: "https://b.test".to_string() },
        Link { id: 3, short_code: "c".to_string(), target_url: "https://c.test".to_string() },
    ];
    poll_once(table.batch_insert(&ctx, &rows)).expect("batch insert");
    let spec = QuerySpec::new(10, 0);
    assert_eq!(poll_once(table.list(&ctx, &spec)).expect("list").len(), 3);

    // Upsert replaces an existing identity instead of duplicating it.
    let replacement =
        Link { id: 2, short_code: "b2".to_string(), target_url: "https://b2.test".to_string() };
    poll_once(table.upsert(&ctx, &replacement)).expect("upsert existing");
    assert_eq!(poll_once(table.list(&ctx, &spec)).expect("list").len(), 3, "no duplicate row");
    let fetched = poll_once(table.get_by(&ctx, "id", "2")).expect("get replaced").expect("row 2");
    assert_eq!(fetched.short_code, "b2");

    // Upsert of a fresh identity inserts.
    let fresh =
        Link { id: 4, short_code: "d".to_string(), target_url: "https://d.test".to_string() };
    poll_once(table.upsert(&ctx, &fresh)).expect("upsert new");
    assert_eq!(poll_once(table.list(&ctx, &spec)).expect("list").len(), 4);

    // Increment adds to a signed-integer column (here the id itself).
    poll_once(table.increment(&ctx, &DataValue::I64(4), "id", 10)).expect("increment");
    assert!(poll_once(table.get_by(&ctx, "id", "4")).expect("old id").is_none());
    let moved = poll_once(table.get_by(&ctx, "id", "14")).expect("new id").expect("row moved");
    assert_eq!(moved.id, 14);

    // Timeout-budgeted list carries the budget and still reads.
    let listed = poll_once(table.list_with_timeout(&ctx, &spec, 250)).expect("list with timeout");
    assert_eq!(listed.len(), 4);
}

#[test]
fn increment_rejects_missing_rows_and_non_integer_columns() {
    let driver = TestDriver::new();
    let table = TypedTable::new(driver);
    let ctx = ctx(ProjectionRole::Authenticated);
    poll_once(table.insert(&ctx, &sample_link())).expect("seed");

    let missing = poll_once(table.increment(&ctx, &DataValue::I64(99), "id", 1))
        .expect_err("missing row");
    assert_eq!(missing.code(), "ORION_DATA_NOT_FOUND");

    let text_col = poll_once(table.increment(&ctx, &DataValue::I64(1), "short_code", 1))
        .expect_err("text column cannot increment");
    assert_eq!(text_col.code(), "ORION_DATA_INCREMENT_NOT_INTEGER");

    let unlisted = poll_once(table.increment(&ctx, &DataValue::I64(1), "nope", 1))
        .expect_err("column outside whitelist");
    assert_eq!(unlisted.code(), "ORION_DATA_FIELD_NOT_WHITELISTED");
}

/// Driver wrapper publishing a different dialect marker, delegating
/// every operation to the reference in-memory driver.
struct NumberedDriver {
    inner: TestDriver,
}

impl DriverPort for NumberedDriver {
    fn driver_name(&self) -> &'static str {
        self.inner.driver_name()
    }

    fn driver_kind(&self) -> DriverKind {
        self.inner.driver_kind()
    }

    fn dialect_marker(&self) -> orion_data::DialectMarker {
        orion_data::DialectMarker::Numbered
    }

    fn execute_query<'a>(
        &'a self,
        ctx: &'a CallContext,
        table: &'a TableContract,
        spec: &'a QuerySpec,
    ) -> orion_contracts::BoxFuture<'a, Result<Vec<DriverRow>, DomainError>> {
        self.inner.execute_query(ctx, table, spec)
    }

    fn begin_uow<'a>(
        &'a self,
        ctx: &'a CallContext,
    ) -> orion_contracts::BoxFuture<'a, Result<Box<dyn orion_contracts::UnitOfWork>, DomainError>> {
        self.inner.begin_uow(ctx)
    }
}

impl MutationPort for NumberedDriver {
    fn insert<'a>(
        &'a self,
        ctx: &'a CallContext,
        table: &'a TableContract,
        row: DriverRow,
    ) -> orion_contracts::BoxFuture<'a, Result<(), DomainError>> {
        self.inner.insert(ctx, table, row)
    }

    fn update_by_id<'a>(
        &'a self,
        ctx: &'a CallContext,
        table: &'a TableContract,
        id_column: &'a str,
        id: &'a DataValue,
        row: DriverRow,
    ) -> orion_contracts::BoxFuture<'a, Result<(), DomainError>> {
        self.inner.update_by_id(ctx, table, id_column, id, row)
    }

    fn delete_by_id<'a>(
        &'a self,
        ctx: &'a CallContext,
        table: &'a TableContract,
        id_column: &'a str,
        id: &'a DataValue,
        deleted_at_ms: i64,
    ) -> orion_contracts::BoxFuture<'a, Result<usize, DomainError>> {
        self.inner.delete_by_id(ctx, table, id_column, id, deleted_at_ms)
    }
}

fn exercise_table<D>(table: &TypedTable<Link, D>, ctx: &CallContext)
where
    D: DriverPort + MutationPort,
{
    poll_once(table.insert(ctx, &sample_link())).expect("insert");
    let replacement = Link {
        id: 1,
        short_code: "zz".to_string(),
        target_url: "https://z.test".to_string(),
    };
    poll_once(table.upsert(ctx, &replacement)).expect("upsert");
    poll_once(table.increment(ctx, &DataValue::I64(1), "id", 5)).expect("increment");
    let row = poll_once(table.get_by(ctx, "id", "6")).expect("get").expect("row moved");
    assert_eq!(row.short_code, "zz", "upsert replaced the stored row");
    let deleted = poll_once(table.delete_by_id(ctx, &DataValue::I64(6), 1_000)).expect("delete");
    assert_eq!(deleted, 1, "exactly one row deleted");
}

#[test]
fn dialect_markers_differ_but_typed_operations_are_equivalent() {
    use orion_data::DialectMarker;

    let ctx = ctx(ProjectionRole::Authenticated);
    let question_table = TypedTable::new(TestDriver::new());
    let numbered_table = TypedTable::new(NumberedDriver { inner: TestDriver::new() });

    assert_eq!(question_table.dialect_marker(), DialectMarker::Question);
    assert_eq!(numbered_table.dialect_marker(), DialectMarker::Numbered);

    exercise_table(&question_table, &ctx);
    exercise_table(&numbered_table, &ctx);
}
