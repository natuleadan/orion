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
