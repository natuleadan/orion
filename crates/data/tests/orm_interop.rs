//! Integration and invariant tests for `orion-data` (`UnitOfWork`, `CallContext`, `ErrorTranslator`, `Outbox`).

use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Waker};

use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, CorrelationId, DistributedLockPort, DomainError,
    ErrorKind, ErrorTranslator, ProjectionRole, ReadConsistency, SchemaDescriptor, SchemaNode,
    TenantScope, UnitOfWork, UnknownFieldsPolicy, Uuid,
};
use orion_data::{
    CrudOperation, CrudPolicy, DataValue, DriverPort, DriverRow, FilterOp, InMemoryDriver,
    InMemoryOutbox, InMemoryUnitOfWork, OutboxContract, OutboxRecord, OutboxStatus, QuerySpec,
    StandardErrorTranslator, TableContract, camel_to_snake_whitelisted,
};

fn poll_once<F: Future>(fut: F) -> F::Output {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let pinned = pin!(fut);
    match pinned.poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("in-memory future unexpectedly yielded Pending"),
    }
}

struct StubLock;

impl DistributedLockPort for StubLock {
    fn try_acquire<'a>(
        &'a self,
        _lock_name: &'a str,
        _ttl_ms: u64,
    ) -> BoxFuture<'a, Result<Option<u64>, DomainError>> {
        Box::pin(async { Ok(Some(42)) })
    }

    fn release<'a>(
        &'a self,
        _lock_name: &'a str,
        _fencing_token: u64,
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async { Ok(()) })
    }
}

static ORDERS_SCHEMA: SchemaDescriptor = SchemaDescriptor {
    name: "orders",
    unknown_fields: UnknownFieldsPolicy::Reject,
    fields: &[],
};

fn sample_table() -> TableContract {
    TableContract {
        table_name: "orders".to_owned(),
        schema: SchemaNode::Object(&ORDERS_SCHEMA),
        allowed_columns: vec!["order_id".to_owned(), "customer_name".to_owned()],
        soft_delete: true,
        audit_log: true,
        crud_policy: CrudPolicy::from_operations(&[CrudOperation::Create, CrudOperation::Read]),
    }
}

#[test]
fn uow_supports_safe_downcast_and_best_effort_drop_rollback() {
    let committed = Arc::new(AtomicBool::new(false));
    let rolled_back = Arc::new(AtomicBool::new(false));
    let mut uow: Box<dyn UnitOfWork> = Box::new(InMemoryUnitOfWork::with_flags(
        Arc::clone(&committed),
        Arc::clone(&rolled_back),
    ));

    let concrete = uow
        .as_any_mut()
        .downcast_mut::<InMemoryUnitOfWork>()
        .expect("safe downcast without unsafe");
    assert_eq!(concrete.tx_tag(), "in-memory-tx");

    drop(uow);
    assert!(!committed.load(Ordering::SeqCst));
    assert!(rolled_back.load(Ordering::SeqCst));
}

#[test]
fn query_whitelist_rejects_injection_and_translates_camel_case() {
    let table = sample_table();
    assert_eq!(
        camel_to_snake_whitelisted("customerName", &table.allowed_columns).expect("whitelisted"),
        "customer_name"
    );
    assert!(camel_to_snake_whitelisted("customerName; DROP TABLE", &table.allowed_columns).is_err());
    assert!(camel_to_snake_whitelisted("secretColumn", &table.allowed_columns).is_err());

    let err = table
        .crud_policy
        .ensure_allowed(CrudOperation::Delete)
        .expect_err("disabled delete must fail");
    assert_eq!(err.kind(), ErrorKind::Forbidden);
}

#[test]
fn error_translator_sanitizes_internal_codes() {
    let translator = StandardErrorTranslator;
    assert_eq!(translator.translate_code("23505").kind(), ErrorKind::Conflict);
    assert_eq!(translator.translate_code("40P01").kind(), ErrorKind::Unavailable);
    assert_eq!(translator.translate_code("NO_ROWS").kind(), ErrorKind::NotFound);

    let internal = translator.translate_code("SELECT * FROM users WHERE secret='x'");
    assert_eq!(internal.kind(), ErrorKind::Internal);
    assert!(!internal.message().contains("SELECT"));
}

#[test]
fn driver_and_outbox_operate_under_call_context_and_lock() {
    let driver = InMemoryDriver::new();
    let mut row = DriverRow::new();
    row.insert("customer_name".to_owned(), DataValue::Text("acme".to_owned()));
    driver.insert_row("orders", row).expect("seed row");

    let table = sample_table();
    let mut spec = QuerySpec::new(10, 0);
    spec.add_camel_filter(&table, "customerName", FilterOp::Eq, "acme")
        .expect("add filter");

    let corr = CorrelationId::new(Uuid::from_bytes([2; 16]));
    let ctx = CallContext::new(
        TenantScope::Tenant(Uuid::from_bytes([1; 16])),
        corr,
        CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Authenticated,
    );

    let rows = poll_once(driver.execute_query(&ctx, &table, &spec)).expect("execute_query");
    assert_eq!(rows.len(), 1);
    let uow_from_driver = poll_once(driver.begin_uow(&ctx)).expect("begin_uow");
    poll_once(uow_from_driver.commit()).expect("commit uow");

    let outbox = InMemoryOutbox::new();
    let mut uow = InMemoryUnitOfWork::new();
    outbox
        .append_in_tx(
            &mut uow,
            OutboxRecord {
                id: "ev-1".to_owned(),
                aggregate_id: "ord-1".to_owned(),
                topic: "orders.created".to_owned(),
                payload: b"{}".to_vec(),
                status: OutboxStatus::Pending,
                attempts: 0,
                created_ms: 1_000,
            },
        )
        .expect("append outbox");

    let lock = StubLock;
    let claimed = poll_once(outbox.claim_pending(&lock, 10)).expect("claim");
    assert_eq!(claimed.len(), 1);
    outbox.mark_dispatched("ev-1").expect("mark dispatched");
    assert_eq!(
        outbox.snapshot().expect("snapshot")[0].status,
        OutboxStatus::Dispatched
    );
    assert_eq!(ctx.correlation_id(), corr);
}

#[test]
fn query_spec_renders_json_for_drivers() {
    let table = sample_table();
    let mut spec = QuerySpec::new(50, 0);
    spec.add_camel_filter(&table, "customerName", FilterOp::Eq, "ada")
        .expect("filter");
    let rendered = orion_codec::to_json_string(&spec.to_json_value()).expect("json");
    assert!(rendered.contains("\"customer_name\""));
    assert!(rendered.contains("\"limit\":50"));
}
