//! Query timeout budget enforcement in the in-memory driver.

use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll, Waker};

use orion_contracts::{
    CallContext, CancellationToken, CorrelationId, ErrorKind, FieldDescriptor, MonotonicClockPort,
    Presence, PrimitiveKind, ProjectionRole, ReadConsistency, SchemaDescriptor, SchemaNode,
    Sensitivity, TenantScope, UnknownFieldsPolicy, Uuid,
};
use orion_data::{
    CrudOperation, CrudPolicy, DataValue, DriverPort, DriverRow, GenericInMemoryDriver, QuerySpec,
    TableContract,
};

mod common;

use common::SpinFactory;

/// Clock advancing a fixed step on every reading.
struct SteppingClock {
    now: AtomicU64,
    step: u64,
}

impl MonotonicClockPort for SteppingClock {
    fn now_ms(&self) -> u64 {
        self.now.fetch_add(self.step, Ordering::SeqCst)
    }
}

static I64_NODE: SchemaNode = SchemaNode::Primitive(PrimitiveKind::I64);
static FIELDS: [FieldDescriptor; 1] = [FieldDescriptor {
    name: "item_id",
    alias: None,
    schema: &I64_NODE,
    presence: Presence::Required,
    sensitivity: Sensitivity::Normal,
    constraints: &[],
    default_value: None,
    min_role: ProjectionRole::Public,
}];
static SCHEMA: SchemaDescriptor = SchemaDescriptor {
    name: "items",
    unknown_fields: UnknownFieldsPolicy::Reject,
    fields: &FIELDS,
};

fn table() -> TableContract {
    TableContract {
        table_name: "items".to_owned(),
        schema: SchemaNode::Object(&SCHEMA),
        allowed_columns: vec!["item_id".to_owned()],
        soft_delete: false,
        audit_log: false,
        crud_policy: CrudPolicy::from_operations(&[CrudOperation::Read]),
    }
}

fn ctx() -> CallContext {
    CallContext::new(
        TenantScope::Global,
        CorrelationId::new(Uuid::from_bytes([3; 16])),
        CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Public,
    )
}

fn poll_once<F: Future>(fut: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    match pin!(fut).poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("in-memory future unexpectedly yielded Pending"),
    }
}

fn seeded(step: u64) -> GenericInMemoryDriver<SpinFactory> {
    let driver = GenericInMemoryDriver::<SpinFactory>::new().with_clock(Arc::new(SteppingClock {
        now: AtomicU64::new(0),
        step,
    }));
    for id in 0..5_i64 {
        let mut row = DriverRow::new();
        row.insert("item_id".to_owned(), DataValue::I64(id));
        driver.insert_row("items", row).expect("seed");
    }
    driver
}

#[test]
fn exhausted_budget_returns_a_typed_timeout_never_partial_rows() {
    let driver = seeded(10);
    let spec = QuerySpec::new(10, 0).with_timeout_ms(25);
    let err = poll_once(driver.execute_query(&ctx(), &table(), &spec)).expect_err("must time out");
    assert_eq!(err.kind(), ErrorKind::Timeout);
    assert_eq!(err.code(), "ORION_DATA_QUERY_TIMEOUT");
}

#[test]
fn query_inside_its_budget_and_without_budget_succeeds() {
    let driver = seeded(1);
    let within = QuerySpec::new(10, 0).with_timeout_ms(1_000);
    let rows = poll_once(driver.execute_query(&ctx(), &table(), &within)).expect("in budget");
    assert_eq!(rows.len(), 5);
    let unlimited = seeded(10_000);
    let none = QuerySpec::new(10, 0);
    assert_eq!(poll_once(unlimited.execute_query(&ctx(), &table(), &none)).expect("no budget").len(), 5);
}

#[test]
fn keyset_pagination_walks_ties_without_repeats_or_skips() {
    let driver = GenericInMemoryDriver::<SpinFactory>::new();
    let mut keyset_table = table();
    keyset_table.allowed_columns = vec![
        "item_id".to_owned(),
        "created_at".to_owned(),
        "id".to_owned(),
    ];
    for (created_at, id) in [(100_i64, 1_i64), (100, 2), (100, 3), (200, 4), (200, 5)] {
        let mut row = DriverRow::new();
        row.insert("item_id".to_owned(), DataValue::I64(id));
        row.insert("created_at".to_owned(), DataValue::Timestamp(created_at));
        row.insert("id".to_owned(), DataValue::I64(id));
        driver.insert_row("items", row).expect("seed keyset row");
    }
    let ids = |rows: &[DriverRow]| -> Vec<i64> {
        rows.iter()
            .map(|row| match row.get("item_id") {
                Some(DataValue::I64(id)) => *id,
                other => panic!("unexpected item_id cell: {other:?}"),
            })
            .collect()
    };
    let page1 = poll_once(driver.execute_query(&ctx(), &keyset_table, &QuerySpec::new(2, 0))).expect("page one");
    assert_eq!(ids(&page1), vec![1, 2]);
    let mut page2_spec = QuerySpec::new(2, 0);
    page2_spec.keyset_after = Some(orion_contracts::KeysetCursor::new(100, 2));
    let page2 = poll_once(driver.execute_query(&ctx(), &keyset_table, &page2_spec)).expect("page two");
    assert_eq!(ids(&page2), vec![3, 4], "tie on created_at=100 must not skip id 3");
    let mut page3_spec = QuerySpec::new(2, 0);
    page3_spec.keyset_after = Some(orion_contracts::KeysetCursor::new(200, 4));
    let page3 = poll_once(driver.execute_query(&ctx(), &keyset_table, &page3_spec)).expect("page three");
    assert_eq!(ids(&page3), vec![5]);
    // Keyset against a contract missing the columns is an error, not a silent pass.
    let narrow = table();
    let mut spec = QuerySpec::new(2, 0);
    spec.keyset_after = Some(orion_contracts::KeysetCursor::new(100, 2));
    let err = poll_once(driver.execute_query(&ctx(), &narrow, &spec)).expect_err("columns must be allowed");
    assert_eq!(err.code(), "ORION_DATA_KEYSET_COLUMNS");
}
