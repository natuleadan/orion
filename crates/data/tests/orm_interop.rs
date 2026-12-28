//! Integration, adversarial, and deterministic property invariant tests for `orion-data`.

use std::fmt::Write as _;
use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use orion_contracts::test_util::Xoshiro256StarStar;
use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, CorrelationId, DistributedLockPort, DomainError,
    ErrorKind, ErrorTranslator, FieldDescriptor, Presence, PrimitiveKind, ProjectionRole,
    ReadConsistency, SchemaDescriptor, SchemaNode, Sensitivity, TenantScope, UnitOfWork,
    UnknownFieldsPolicy, Uuid,
};
use orion_data::{
    CrudOperation, CrudPolicy, DataValue, DriverPort, DriverRow, FilterExpr, FilterOp,
    GenericInMemoryDriver, GenericInMemoryLedger, GenericInMemoryOutbox,
    GenericInMemoryUnitOfWork, OutboxContract, OutboxRecovery, OutboxRecord, OutboxStatus, QuerySpec,
    SortDirection, StandardErrorTranslator, TableContract, camel_to_snake_whitelisted,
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

struct StubLock(AtomicBool);

impl StubLock {
    fn new() -> Self {
        Self(AtomicBool::new(false))
    }
}

impl DistributedLockPort for StubLock {
    fn try_acquire<'a>(
        &'a self,
        _lock_name: &'a str,
        _ttl_ms: u64,
    ) -> BoxFuture<'a, Result<Option<u64>, DomainError>> {
        Box::pin(async {
            if self
                .0
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                Ok(Some(42))
            } else {
                Ok(None)
            }
        })
    }

    fn release<'a>(
        &'a self,
        _lock_name: &'a str,
        _fencing_token: u64,
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async {
            self.0.store(false, Ordering::SeqCst);
            Ok(())
        })
    }
}

static STR_NODE: SchemaNode = SchemaNode::Primitive(PrimitiveKind::Str);
static I64_NODE: SchemaNode = SchemaNode::Primitive(PrimitiveKind::I64);
static ORDERS_FIELDS: [FieldDescriptor; 4] = [
    FieldDescriptor {
        name: "order_id",
        alias: None,
        schema: &I64_NODE,
        presence: Presence::Required,
        sensitivity: Sensitivity::Normal,
        constraints: &[],
        default_value: None,
        min_role: ProjectionRole::Public,
    },
    FieldDescriptor {
        name: "customer_name",
        alias: None,
        schema: &STR_NODE,
        presence: Presence::Required,
        sensitivity: Sensitivity::Normal,
        constraints: &[],
        default_value: None,
        min_role: ProjectionRole::Authenticated,
    },
    FieldDescriptor {
        name: "internal_note",
        alias: None,
        schema: &STR_NODE,
        presence: Presence::Optional,
        sensitivity: Sensitivity::Normal,
        constraints: &[],
        default_value: None,
        min_role: ProjectionRole::Admin,
    },
    FieldDescriptor {
        name: "api_secret",
        alias: None,
        schema: &STR_NODE,
        presence: Presence::Optional,
        sensitivity: Sensitivity::Secret,
        constraints: &[],
        default_value: None,
        min_role: ProjectionRole::Admin,
    },
];
static ORDERS_SCHEMA: SchemaDescriptor = SchemaDescriptor {
    name: "orders",
    unknown_fields: UnknownFieldsPolicy::Reject,
    fields: &ORDERS_FIELDS,
};

fn sample_table() -> TableContract {
    TableContract {
        table_name: "orders".to_owned(),
        schema: SchemaNode::Object(&ORDERS_SCHEMA),
        allowed_columns: vec![
            "order_id".to_owned(),
            "customer_name".to_owned(),
            "internal_note".to_owned(),
        ],
        soft_delete: true,
        audit_log: true,
        crud_policy: CrudPolicy::from_operations(&[
            CrudOperation::Create,
            CrudOperation::Read,
            CrudOperation::Delete,
        ]),
    }
}

#[test]
fn uow_atomic_outbox_commit_explicit_rollback_and_drop() {
    let outbox = GenericInMemoryOutbox::<SpinFactory>::new();
    let rec = OutboxRecord {
        id: "ev-rb".to_owned(),
        aggregate_id: "ord-1".to_owned(),
        topic: "orders.created".to_owned(),
        payload: b"{}".to_vec(),
        status: OutboxStatus::Pending,
        attempts: 0,
        created_ms: 1_000,
        lease_token: None,
        leased_until_ms: None,
    };

    // Explicit rollback via Box<dyn UnitOfWork> must discard staged outbox records.
    let committed = Arc::new(AtomicBool::new(false));
    let rolled_back = Arc::new(AtomicBool::new(false));
    let mut uow: Box<dyn UnitOfWork> = Box::new(GenericInMemoryUnitOfWork::<SpinFactory>::with_flags(
        Arc::clone(&committed),
        Arc::clone(&rolled_back),
    ));
    outbox.append_in_tx(uow.as_mut(), rec.clone()).expect("stage");
    assert_eq!(outbox.snapshot().expect("snap").len(), 0);
    poll_once(uow.rollback()).expect("rollback");
    assert!(!committed.load(Ordering::SeqCst));
    assert!(rolled_back.load(Ordering::SeqCst));
    assert_eq!(outbox.snapshot().expect("snap").len(), 0);

    // Commit flushes staged record atomically and allows claiming/dispatching.
    let mut uow2: Box<dyn UnitOfWork> = Box::new(GenericInMemoryUnitOfWork::<SpinFactory>::new());
    outbox.append_in_tx(uow2.as_mut(), rec).expect("stage2");
    poll_once(uow2.commit()).expect("commit2");
    assert_eq!(outbox.snapshot().expect("snap2").len(), 1);
    let claimed = poll_once(outbox.claim_pending(&StubLock::new(), 10, 1_000)).expect("claim");
    assert_eq!(claimed.len(), 1);
    assert_eq!(claimed[0].status, OutboxStatus::InFlight);
    // Second worker claiming concurrently/immediately sees zero Pending records (no double-send).
    let claimed_second = poll_once(outbox.claim_pending(&StubLock::new(), 10, 1_000)).expect("claim2");
    assert_eq!(claimed_second, Vec::new(), "second worker must not reclaim");
    // Requeue restores Pending once before DeadLetter at max_attempts=2.
    let first_token = claimed[0].lease_token.expect("first lease token");
    assert_eq!(
        outbox
            .requeue_in_flight("ev-rb", first_token, 2)
            .expect("requeue"),
        OutboxStatus::Pending
    );
    let reclaimed = poll_once(outbox.claim_pending(&StubLock::new(), 10, 1_000)).expect("reclaim");
    assert_eq!(reclaimed.len(), 1);
    let second_token = reclaimed[0].lease_token.expect("second lease token");
    outbox
        .mark_dispatched("ev-rb", second_token)
        .expect("dispatch");
    assert_eq!(outbox.snapshot().expect("after")[0].status, OutboxStatus::Dispatched);
    assert!(outbox.requeue_in_flight("ev-rb", second_token, 2).is_err());
}

#[test]
fn outbox_claim_is_exclusive_across_concurrent_workers() {
    let outbox = Arc::new(GenericInMemoryOutbox::<SpinFactory>::new());
    let rec = OutboxRecord {
        id: "ev-concurrent".to_owned(),
        aggregate_id: "ord-1".to_owned(),
        topic: "orders.created".to_owned(),
        payload: b"{}".to_vec(),
        status: OutboxStatus::Pending,
        attempts: 0,
        created_ms: 2_000,
        lease_token: None,
        leased_until_ms: None,
    };
    let mut uow: Box<dyn UnitOfWork> = Box::new(GenericInMemoryUnitOfWork::<SpinFactory>::new());
    outbox.append_in_tx(uow.as_mut(), rec).expect("stage");
    poll_once(uow.commit()).expect("commit");

    let lock = StubLock::new();
    let ids = std::thread::scope(|scope| {
        let first = scope.spawn(|| poll_once(outbox.claim_pending(&lock, 1, 1_000)).expect("first"));
        let second = scope.spawn(|| poll_once(outbox.claim_pending(&lock, 1, 1_000)).expect("second"));
        let mut ids = Vec::new();
        ids.extend(first.join().expect("join first").into_iter().map(|r| r.id));
        ids.extend(second.join().expect("join second").into_iter().map(|r| r.id));
        ids
    });
    assert_eq!(ids, vec!["ev-concurrent".to_owned()], "exactly one claim");
}

#[test]
fn outbox_lease_expiry_reclaims_then_dead_letters() {
    let outbox = GenericInMemoryOutbox::<SpinFactory>::new();
    let rec = OutboxRecord {
        id: "ev-expiry".to_owned(),
        aggregate_id: "ord-2".to_owned(),
        topic: "orders.created".to_owned(),
        payload: b"{}".to_vec(),
        status: OutboxStatus::Pending,
        attempts: 0,
        created_ms: 0,
        lease_token: None,
        leased_until_ms: None,
    };
    let mut uow: Box<dyn UnitOfWork> = Box::new(GenericInMemoryUnitOfWork::<SpinFactory>::new());
    outbox.append_in_tx(uow.as_mut(), rec).expect("stage");
    poll_once(uow.commit()).expect("commit");
    let claimed = poll_once(outbox.claim_pending(&StubLock::new(), 1, 0)).expect("claim");
    assert_eq!(claimed[0].leased_until_ms, Some(5_000));
    assert_eq!(outbox.reclaim_expired(4_999, 2).expect("recheck"), 0);
    assert_eq!(
        outbox.reclaim_expired(5_000, 2).expect("reclaim"),
        1
    );
    assert_eq!(
        outbox.snapshot().expect("snap")[0].status,
        OutboxStatus::Pending
    );
    let _ = poll_once(outbox.claim_pending(&StubLock::new(), 1, 6_000)).expect("reclaim");
    assert_eq!(outbox.reclaim_expired(12_000, 2).expect("dead"), 1);
    assert_eq!(
        outbox.snapshot().expect("snap2")[0].status,
        OutboxStatus::DeadLetter
    );
}

#[test]
fn query_rls_role_projection_soft_delete_sorting_and_405_policy() {
    let table = sample_table();
    assert_eq!(
        camel_to_snake_whitelisted("customerName", &table.allowed_columns).expect("whitelisted"),
        "customer_name"
    );
    assert!(camel_to_snake_whitelisted("customerName; DROP TABLE", &table.allowed_columns).is_err());

    let method_err = table
        .crud_policy
        .ensure_allowed(CrudOperation::Update)
        .expect_err("disabled update must fail");
    assert_eq!(method_err.kind(), ErrorKind::MethodNotAllowed);
    assert_eq!(method_err.kind().http_status(), 405);

    let driver = GenericInMemoryDriver::<SpinFactory>::new();
    let t1 = Uuid::from_bytes([1; 16]);
    let t2 = Uuid::from_bytes([2; 16]);
    for (oid, tenant, name) in [(10_i64, t1, "beta"), (20, t1, "alpha"), (30, t2, "gamma")] {
        let mut row = DriverRow::new();
        row.insert("order_id".to_owned(), DataValue::I64(oid));
        row.insert("tenant_id".to_owned(), DataValue::Text(tenant.to_string()));
        row.insert("customer_name".to_owned(), DataValue::Text(name.to_owned()));
        row.insert("internal_note".to_owned(), DataValue::Text("vip".to_owned()));
        row.insert("api_secret".to_owned(), DataValue::Text("sk_live".to_owned()));
        driver.insert_row("orders", row).expect("seed");
    }

    let auth_ctx = CallContext::new(
        TenantScope::Tenant(t1),
        CorrelationId::new(Uuid::from_bytes([9; 16])),
        CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Authenticated,
    );
    let mut spec = QuerySpec::new(10, 0);
    spec.add_camel_filter(&table, "orderId", FilterOp::Gte, "10").expect("gte");
    spec.add_camel_sort(&table, "customerName", SortDirection::Asc).expect("sort");

    let rows = poll_once(driver.execute_query(&auth_ctx, &table, &spec)).expect("query");
    assert_eq!(rows.len(), 2, "strict tenant isolation must exclude t2");
    assert_eq!(rows[0].get("customer_name"), Some(&DataValue::Text("alpha".to_owned())));
    assert!(!rows[0].contains_key("internal_note"), "Admin field hidden from Authenticated");
    assert!(!rows[0].contains_key("api_secret"), "Secret field must never be projected");

    // Soft-delete row 20 and verify Authenticated hides it while Admin + include_deleted sees it.
    let deleted = driver
        .soft_delete_row(&auth_ctx, &table, "order_id", &DataValue::I64(20), 5_000)
        .expect("soft delete");
    assert_eq!(deleted, 1);
    assert_eq!(
        driver
            .soft_delete_row(&auth_ctx, &table, "order_id", &DataValue::I64(999), 5_000)
            .expect_err("missing row must 404")
            .kind(),
        ErrorKind::NotFound
    );
    assert_eq!(driver.audit_snapshot().expect("audit snapshot").len(), 1);
    assert_eq!(poll_once(driver.execute_query(&auth_ctx, &table, &spec)).expect("q2").len(), 1);

    let admin_ctx = CallContext::new(
        TenantScope::Tenant(t1),
        CorrelationId::new(Uuid::from_bytes([8; 16])),
        CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Admin,
    );
    let admin_spec = spec.with_include_deleted();
    let admin_rows = poll_once(driver.execute_query(&admin_ctx, &table, &admin_spec)).expect("admin");
    assert_eq!(admin_rows.len(), 2);
    assert!(admin_rows[0].contains_key("internal_note"));
    assert!(!admin_rows[0].contains_key("api_secret"));
}

#[test]
fn error_translator_http_statuses_and_rfc9457_problem_json() {
    let translator = StandardErrorTranslator;
    let conflict = translator.translate_code("23505");
    assert_eq!(conflict.kind().http_status(), 409);
    let body = StandardErrorTranslator::to_problem_json(&conflict);
    assert!(body.contains("\"status\":409"));
    assert_eq!(translator.translate_code("40P01").kind().http_status(), 503);
    assert_eq!(translator.translate_code("NO_ROWS").kind().http_status(), 404);
    assert_eq!(translator.translate_code("23503").kind().http_status(), 422);

    let internal = translator.translate_code("SELECT * FROM users WHERE secret='x'");
    assert_eq!(internal.kind().http_status(), 500);
    assert!(!StandardErrorTranslator::to_problem_json(&internal).contains("SELECT"));
}

#[test]
fn read_consistency_replica_routing_hmac_cursor_and_uuid_timestamp_values() {
    let table = sample_table();
    let driver = GenericInMemoryDriver::<SpinFactory>::new();
    let t1 = Uuid::from_bytes([3; 16]);
    let mut primary_row = DriverRow::new();
    primary_row.insert("order_id".to_owned(), DataValue::I64(1));
    primary_row.insert("tenant_id".to_owned(), DataValue::Text(t1.to_string()));
    primary_row.insert("customer_name".to_owned(), DataValue::Text("primary-name".to_owned()));
    primary_row.insert("created_at".to_owned(), DataValue::Timestamp(1_700_000_000));
    primary_row.insert("entity_uuid".to_owned(), DataValue::Uuid([7; 16]));
    driver.insert_row("orders", primary_row).expect("primary");

    let mut replica_row = DriverRow::new();
    replica_row.insert("order_id".to_owned(), DataValue::I64(1));
    replica_row.insert("tenant_id".to_owned(), DataValue::Text(t1.to_string()));
    replica_row.insert("customer_name".to_owned(), DataValue::Text("replica-name".to_owned()));
    driver.insert_replica_row("orders", replica_row).expect("replica");

    let primary_ctx = CallContext::new(
        TenantScope::Tenant(t1),
        CorrelationId::new(Uuid::from_bytes([1; 16])),
        CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Authenticated,
    );
    let replica_ctx = CallContext::new(
        TenantScope::Tenant(t1),
        CorrelationId::new(Uuid::from_bytes([2; 16])),
        CancellationToken::new(),
        ReadConsistency::Replica,
        ProjectionRole::Authenticated,
    );
    let spec = QuerySpec::new(10, 0);
    let p_rows = poll_once(driver.execute_query(&primary_ctx, &table, &spec)).expect("p");
    let r_rows = poll_once(driver.execute_query(&replica_ctx, &table, &spec)).expect("r");
    assert_eq!(p_rows[0].get("customer_name"), Some(&DataValue::Text("primary-name".to_owned())));
    assert_eq!(r_rows[0].get("customer_name"), Some(&DataValue::Text("replica-name".to_owned())));

    let key = b"cursor-hmac-secret";
    let token = orion_data::sign_cursor(key, b"order_id=100");
    let req = orion_data::CursorRequest::new(50_000, Some(token.clone()));
    assert_eq!(req.effective_limit(), orion_data::MAX_QUERY_LIMIT);
    assert_eq!(
        orion_data::verify_cursor(key, &token).expect("valid cursor"),
        b"order_id=100"
    );
    assert!(orion_data::verify_cursor(key, &format!("{token}00")).is_err());
    assert!(orion_data::verify_cursor(b"wrong-key", &token).is_err());
    assert!(orion_data::verify_cursor(key, &token.to_uppercase()).is_err());
}

#[test]
fn decimal_scale_and_canonical_uuid_filters_match_exact_values() {
    let table = sample_table();
    let driver = GenericInMemoryDriver::<SpinFactory>::new();
    let tenant = Uuid::from_bytes([9; 16]);
    let id = Uuid::from_bytes([7; 16]);
    let mut row = DriverRow::new();
    row.insert("tenant_id".to_owned(), DataValue::Text(tenant.to_string()));
    row.insert("entity_uuid".to_owned(), DataValue::Uuid([7; 16]));
    row.insert("price".to_owned(), DataValue::Decimal(100, 2));
    driver.insert_row("orders", row).expect("row");

    let ctx = CallContext::new(
        TenantScope::Tenant(tenant),
        CorrelationId::new(Uuid::from_bytes([1; 16])),
        CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Authenticated,
    );
    let count_with = |column: &str, op: FilterOp, value: &str| {
        let mut spec = QuerySpec::new(10, 0);
        spec.filters.push(FilterExpr { column: column.to_owned(), op, value: value.to_owned() });
        poll_once(driver.execute_query(&ctx, &table, &spec)).expect("query").len()
    };
    assert_eq!(count_with("entity_uuid", FilterOp::Eq, &id.to_string()), 1);
    let compact = id.as_bytes().iter().fold(String::with_capacity(32), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    });
    assert_eq!(count_with("entity_uuid", FilterOp::Eq, &compact), 1);
    assert_eq!(count_with("price", FilterOp::Eq, "1.00"), 1);
    assert_eq!(count_with("price", FilterOp::Eq, "1"), 1);
    assert_eq!(count_with("price", FilterOp::Gt, "60"), 0);
    assert_eq!(count_with("price", FilterOp::Eq, "2.00"), 0);
}

#[test]
fn concurrent_inventory_30_purchases_against_stock_10_prevents_oversell() {
    let ledger = GenericInMemoryLedger::<SpinFactory>::new();
    ledger.seed_stock("sku-1", 10).expect("seed");
    let ok_201 = AtomicUsize::new(0);
    let conflict_409 = AtomicUsize::new(0);

    std::thread::scope(|s| {
        for _ in 0..30 {
            s.spawn(|| match ledger.purchase_stock("sku-1", 1) {
                Ok(_) => {
                    ok_201.fetch_add(1, Ordering::Relaxed);
                }
                Err(e) if e.kind().http_status() == 409 => {
                    conflict_409.fetch_add(1, Ordering::Relaxed);
                }
                Err(other) => panic!("unexpected error: {other}"),
            });
        }
    });

    assert_eq!(ok_201.load(Ordering::Relaxed), 10);
    assert_eq!(conflict_409.load(Ordering::Relaxed), 20);
    assert_eq!(ledger.stock_of("sku-1").expect("stock"), 0);
}

#[test]
fn monetary_ledger_conservation_and_self_transfer_property_1000_cases() {
    let ledger = GenericInMemoryLedger::<SpinFactory>::new();
    let accounts = ["acc-a", "acc-b", "acc-c"];
    for acc in accounts {
        ledger.seed_balance(acc, 1_000).expect("seed");
    }
    let expected_total = 3_000_u128;
    let mut rng = Xoshiro256StarStar::from_env_or_default(0xD47A_0001);

    for _ in 0..1_000 {
        let from_idx = usize::try_from(rng.gen_u64_below(3)).unwrap_or(0);
        let to_idx = usize::try_from(rng.gen_u64_below(3)).unwrap_or(0);
        let amount = rng.gen_u64_below(500) + 1;
        let _ = ledger.transfer_balance(accounts[from_idx], accounts[to_idx], amount);
        assert_eq!(ledger.total_balance().expect("sum"), expected_total);
    }

    // Explicit self-transfer check must not double-debit or alter balance; zero amount rejected.
    assert_eq!(
        ledger.transfer_balance("acc-a", "acc-b", 0).expect_err("zero").kind(),
        ErrorKind::InvalidInput
    );
    ledger.transfer_balance("acc-a", "acc-a", 100).expect("self transfer");
    assert_eq!(ledger.total_balance().expect("sum"), expected_total);
}
