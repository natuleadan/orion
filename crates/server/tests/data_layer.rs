//! Data layer behavior: tenancy, unit of work, drivers, outbox, cursors, CRUD policy, and ledger invariants.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering, AtomicU32};
use orion_auth::router::{TenantGuard, TenantId};
use orion_auth::{AccessFailure, AuthPrincipal, AuthRouter, CredentialSource};
use orion_contracts::{BoxFuture, CallContext, CancellationToken, CorrelationId, DistributedLockPort, DomainError, ErrorKind, ErrorTranslator, FieldDescriptor, Presence, PrimitiveKind, ProjectionRole, ReadConsistency, SchemaDescriptor, SchemaNode, Sensitivity, TenantScope, UnitOfWork, UnknownFieldsPolicy, Uuid};
use orion_server::data::{CrudOperation, TableContract, verify_cursor, InMemoryLedger};
use orion_data::{CrudPolicy, DataValue, DriverPort, DriverRow, FilterOp, InMemoryDriver, InMemoryOutbox, InMemoryUnitOfWork, OutboxContract, OutboxRecord, OutboxStatus, QuerySpec, SortDirection, StandardErrorTranslator};
use orion_runtime::{HookRegistry, LifecycleEvent};
use orion_contracts::ports::cancel::{CancelGuard, CancelSafeUnitOfWork, revert_on_cancel};

fn run<F: Future<Output = ()>>(f: F) { tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime").block_on(f) }

static PRIMITIVE: SchemaNode = SchemaNode::Primitive(PrimitiveKind::Str);

static I64_NODE: SchemaNode = SchemaNode::Primitive(PrimitiveKind::I64);

static FIELDS: &[FieldDescriptor] = &[
    FieldDescriptor { name: "order_id", alias: None, schema: &I64_NODE, presence: Presence::Required, sensitivity: Sensitivity::Normal, constraints: &[], default_value: None, min_role: ProjectionRole::Public },
    FieldDescriptor { name: "tenant_id", alias: None, schema: &PRIMITIVE, presence: Presence::Required, sensitivity: Sensitivity::Normal, constraints: &[], default_value: None, min_role: ProjectionRole::Public },
    FieldDescriptor { name: "customer_name", alias: None, schema: &PRIMITIVE, presence: Presence::Required, sensitivity: Sensitivity::Normal, constraints: &[], default_value: None, min_role: ProjectionRole::Authenticated },
];

static SCHEMA_A: SchemaDescriptor = SchemaDescriptor { name: "orders", fields: FIELDS, unknown_fields: UnknownFieldsPolicy::Reject };

fn order_table() -> TableContract { TableContract { table_name: String::from("orders"), schema: SchemaNode::Object(&SCHEMA_A), allowed_columns: vec![String::from("customer_name"), String::from("order_id")], soft_delete: false, audit_log: false, crud_policy: CrudPolicy::from_operations(&[CrudOperation::Read]) } }

fn tenant_ctx(tenant: Uuid, role: ProjectionRole, consistency: ReadConsistency) -> CallContext { CallContext::new(TenantScope::Tenant(tenant), CorrelationId::default(), CancellationToken::new(), consistency, role) }

static SCHEMA: SchemaDescriptor = SchemaDescriptor { name: "orders", unknown_fields: UnknownFieldsPolicy::Reject, fields: &[] };

fn table() -> TableContract { TableContract { table_name: String::from("orders"), schema: SchemaNode::Object(&SCHEMA), allowed_columns: vec![String::from("customer_name")], soft_delete: true, audit_log: true, crud_policy: CrudPolicy::from_operations(&[CrudOperation::Create, CrudOperation::Read, CrudOperation::Delete]) } }

fn block_on<F: Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime").block_on(future)
}

#[derive(Debug, Default)] struct Ledger { commits: Arc<AtomicUsize>, rollbacks: Arc<AtomicUsize>, reverts: Arc<AtomicUsize> }

impl UnitOfWork for Ledger {
    fn commit(self: Box<Self>) -> BoxFuture<'static, Result<(), DomainError>> {
        let c = Arc::clone(&self.commits); Box::pin(async move { c.fetch_add(1, Ordering::SeqCst); Ok(()) })
    }
    fn rollback(self: Box<Self>) -> BoxFuture<'static, Result<(), DomainError>> {
        let c = Arc::clone(&self.rollbacks); Box::pin(async move { c.fetch_add(1, Ordering::SeqCst); Ok(()) })
    }
    fn as_any_mut(&mut self) -> &mut dyn core::any::Any { self } }

impl CancelSafeUnitOfWork for Ledger {
    fn revert_on_cancel(&mut self) { self.reverts.fetch_add(1, Ordering::SeqCst); } }

#[test]
fn tenant_header_ignored_unless_role_authorizes() {
    const A: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"; const B: &str = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
    let r = AuthRouter::new(vec![CredentialSource::Bearer]);
    let p = AuthPrincipal { subject_id: String::from("u1"), tenant_id: Some(String::from(A)), roles: Vec::new(), source: CredentialSource::Bearer, requires_csrf: false };
    assert_eq!(r.resolve_principal_tenant(&p, Some(B), &[]).expect("ignored"), Some(TenantId::parse(A).expect("uuid").scope()));
    assert_eq!(r.ensure_principal_tenant(&p, Some(B), &[]), Err(AccessFailure::Forbidden));
    let elevated = r.with_tenant_guard(TenantGuard::new(&["tenant_admin"]));
    assert_eq!(elevated.resolve_principal_tenant(&p, Some(B), &["tenant_admin"]).expect("authorized"), Some(TenantId::parse(B).expect("uuid").scope()));
}

#[test]
fn lifecycle_hooks_boot_and_shutdown_order() {
    let mut registry = HookRegistry::new(); let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    for (id, hook) in [("configure", LifecycleEvent::ModuleConfigured), ("init", LifecycleEvent::ModuleInitialized), ("ready", LifecycleEvent::ListenerReady), ("destroy", LifecycleEvent::ModuleTeardown), ("after", LifecycleEvent::ShutdownComplete)] {
        let log = Arc::clone(&seen); registry.subscribe(id, hook, move |_| { log.lock().expect("log").push(id); });
    }
    let boot: Vec<&str> = registry.startup().into_iter().map(|(id, _)| id).collect(); let stop: Vec<&str> = registry.shutdown().into_iter().map(|(id, _)| id).collect();
    assert_eq!(boot, vec!["configure", "init", "ready"]); assert_eq!(stop, vec!["destroy", "after"]); assert_eq!(seen.lock().expect("log").len(), 5);
}

#[test]
fn unit_of_work_downcast_commit_and_rollback() {
    let mut unit: Box<dyn UnitOfWork> = Box::new(InMemoryUnitOfWork::new());
    assert!(unit.as_any_mut().downcast_mut::<InMemoryUnitOfWork>().is_some()); run(async move { unit.commit().await.expect("commit") });
    let rolled: Box<dyn UnitOfWork> = Box::new(InMemoryUnitOfWork::new()); run(async move { rolled.rollback().await.expect("rollback") });
}

#[test]
fn primary_read_overrides_replica() {
    let driver = InMemoryDriver::default(); let tenant = Uuid::from_bytes([3; 16]);
    let mut primary = DriverRow::new(); primary.insert(String::from("order_id"), DataValue::I64(1)); primary.insert(String::from("tenant_id"), DataValue::Text(tenant.to_string())); primary.insert(String::from("customer_name"), DataValue::Text(String::from("primary"))); driver.insert_row("orders", primary).expect("primary");
    let mut replica = DriverRow::new(); replica.insert(String::from("order_id"), DataValue::I64(1)); replica.insert(String::from("tenant_id"), DataValue::Text(tenant.to_string())); replica.insert(String::from("customer_name"), DataValue::Text(String::from("replica"))); driver.insert_replica_row("orders", replica).expect("replica");
    let table = order_table(); let pctx = tenant_ctx(tenant, ProjectionRole::Authenticated, ReadConsistency::Primary); let rctx = tenant_ctx(tenant, ProjectionRole::Authenticated, ReadConsistency::Replica);
    run(async { let spec = QuerySpec::new(10, 0); let p = driver.execute_query(&pctx, &table, &spec).await.expect("primary"); let r = driver.execute_query(&rctx, &table, &spec).await.expect("replica"); assert_eq!(p[0].get("customer_name"), Some(&DataValue::Text(String::from("primary")))); assert_eq!(r[0].get("customer_name"), Some(&DataValue::Text(String::from("replica")))); });
}

#[test]
fn error_translator_maps_codes_without_sql_leak() {
    let t = StandardErrorTranslator; assert_eq!(t.translate_code("23505").kind().http_status(), 409); assert_eq!(t.translate_code("40P01").kind().http_status(), 503);
    let internal = t.translate_code("SELECT * FROM users WHERE secret='x'"); assert_eq!(internal.kind().http_status(), 500);
    let body = StandardErrorTranslator::to_problem_json(&internal); assert!(!body.contains("SELECT")); assert!(body.contains("\"status\":500"));
}

#[test]
fn tenant_scope_filters_driver_rows() {
    let driver = InMemoryDriver::default(); let a = Uuid::from_bytes([1; 16]); let b = Uuid::from_bytes([2; 16]);
    for (id, tenant) in [(1_i64, a), (2_i64, b)] { let mut row = DriverRow::new(); row.insert(String::from("order_id"), DataValue::I64(id)); row.insert(String::from("tenant_id"), DataValue::Text(tenant.to_string())); driver.insert_row("orders", row).expect("seed"); }
    let table = order_table(); let scoped = tenant_ctx(a, ProjectionRole::Authenticated, ReadConsistency::Primary);
    run(async { let rows = driver.execute_query(&scoped, &table, &QuerySpec::new(10, 0)).await.expect("query"); assert_eq!(rows.len(), 1); assert_eq!(rows[0].get("order_id"), Some(&DataValue::I64(1))); });
}

#[test]
fn outbox_claims_once_under_distributed_lock() {
    struct Lock(AtomicUsize); impl DistributedLockPort for Lock {
        fn try_acquire<'a>(&'a self, _: &'a str, _: u64) -> BoxFuture<'a, Result<Option<u64>, DomainError>> { let t = u64::try_from(self.0.fetch_add(1, Ordering::SeqCst)).unwrap_or(u64::MAX) + 1; Box::pin(async move { Ok(Some(t)) }) }
        fn release<'a>(&'a self, _: &'a str, _: u64) -> BoxFuture<'a, Result<(), DomainError>> { Box::pin(async { Ok(()) }) }
    }
    let outbox = InMemoryOutbox::new(); let mut unit: Box<dyn UnitOfWork> = Box::new(InMemoryUnitOfWork::new());
    outbox.append_in_tx(unit.as_mut(), OutboxRecord { id: String::from("ev-1"), aggregate_id: String::from("ord-1"), topic: String::from("orders.created"), payload: b"{}".to_vec(), status: OutboxStatus::Pending, attempts: 0, created_ms: 1_000, lease_token: None, leased_until_ms: None }).expect("stage");
    run(async move { unit.commit().await.expect("commit") });
    run(async { let first = outbox.claim_pending(&Lock(AtomicUsize::new(0)), 10, 1_000).await.expect("first"); assert_eq!(first.len(), 1); assert_eq!(first[0].status, OutboxStatus::InFlight); let second = outbox.claim_pending(&Lock(AtomicUsize::new(0)), 10, 1_000).await.expect("second"); assert_eq!(second, Vec::new()); });
}

#[test]
fn signed_cursor_and_whitelisted_sort() {
    let token = orion_data::sign_cursor(b"cursor-secret", b"order_id=100"); assert_eq!(verify_cursor(b"cursor-secret", &token).expect("verify"), b"order_id=100"); assert!(verify_cursor(b"wrong-secret", &token).is_err());
    let table = order_table(); let mut spec = QuerySpec::new(50_000, 0); spec.add_camel_sort(&table, "customerName", SortDirection::Asc).expect("sort");
    assert_eq!(spec.sorts.len(), 1); assert!(spec.add_camel_sort(&table, "customerName; DROP", SortDirection::Asc).is_err());
    let mut filtered = QuerySpec::new(10, 0); filtered.add_camel_filter(&table, "orderId", FilterOp::Gte, "10").expect("filter"); assert_eq!(filtered.filters.len(), 1);
}

#[test]
fn thirty_purchases_against_stock_ten_never_oversell() {
    let ledger = InMemoryLedger::default(); ledger.seed_stock("sku", 10).expect("seed");
    let ok = Arc::new(AtomicU32::new(0)); let bad = Arc::new(AtomicU32::new(0)); let shared = &ledger;
    std::thread::scope(|s| { for _ in 0..30 { let (ok, bad) = (Arc::clone(&ok), Arc::clone(&bad));
        s.spawn(move || match shared.purchase_stock("sku", 1) { Ok(_) => { ok.fetch_add(1, Ordering::SeqCst); } Err(e) if e.kind() == ErrorKind::Conflict => { bad.fetch_add(1, Ordering::SeqCst); } Err(e) => panic!("unexpected {e}") }); } });
    assert_eq!(ok.load(Ordering::SeqCst), 10); assert_eq!(bad.load(Ordering::SeqCst), 20);
    assert_eq!(ledger.stock_of("sku").expect("stock"), 0);
}

#[test]
fn self_transfer_and_nonpositive_amounts_conserve_balance() {
    let l = InMemoryLedger::default(); l.seed_balance("a", 1_000).expect("a"); l.seed_balance("b", 500).expect("b");
    assert_eq!(l.transfer_balance("a", "b", 0).unwrap_err().kind(), ErrorKind::InvalidInput);
    l.transfer_balance("a", "a", 100).expect("self"); assert_eq!(l.total_balance().expect("sum"), 1_500);
}

#[test]
fn camel_filters_are_whitelisted_and_injection_rejected() {
    let t = table();
    assert_eq!(orion_data::camel_to_snake_whitelisted("customerName", &t.allowed_columns).expect("allowed"), "customer_name");
    assert!(orion_data::camel_to_snake_whitelisted("customerName; DROP TABLE orders", &t.allowed_columns).is_err());
}

#[test]
fn disabled_crud_operations_return_method_not_allowed() {
    let t = table(); let e = t.crud_policy.ensure_allowed(CrudOperation::Update).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::MethodNotAllowed); assert_eq!(e.kind().http_status(), 405);
    assert!(t.crud_policy.ensure_allowed(CrudOperation::Read).is_ok());
}

#[test]
fn soft_delete_hides_rows_and_keeps_an_audit_trail() {
    use orion_server::data::QuerySpec;
    run(async {
        let d = InMemoryDriver::default(); let t = table(); let tenant = Uuid::from_bytes([1; 16]);
        let mut row = DriverRow::new(); row.insert(String::from("order_id"), DataValue::I64(1)); row.insert(String::from("tenant_id"), DataValue::Text(tenant.to_string()));
        d.insert_row("orders", row).expect("seed");
        let c = CallContext::new(TenantScope::Tenant(tenant), CorrelationId::default(), CancellationToken::new(), ReadConsistency::Primary, ProjectionRole::Authenticated);
        let spec = QuerySpec::new(10, 0);
        assert_eq!(d.execute_query(&c, &t, &spec).await.expect("before").len(), 1, "row visible before delete");
        assert_eq!(d.soft_delete_row(&c, &t, "order_id", &DataValue::I64(1), 500).expect("delete"), 1);
        assert_eq!(d.execute_query(&c, &t, &spec).await.expect("after").len(), 0, "soft-deleted row hidden");
        assert_eq!(d.audit_snapshot().expect("audit").len(), 1);
    });
}

#[test]
fn server_errors_do_not_leak_sql_details() {
    let t = orion_server::data::StandardErrorTranslator;
    let e = t.translate_code("SELECT * FROM users WHERE secret='x'");
    assert_eq!(e.kind().http_status(), 500);
    let body = orion_server::data::StandardErrorTranslator::to_problem_json(&e);
    assert!(!body.contains("SELECT")); assert!(body.contains("\"status\":500"));
}

#[test] fn cancel_guard_reverts_without_committing() {
    let l = Ledger::default(); let token = CancellationToken::new(); token.cancel();
    let work = Box::new(Ledger { commits: Arc::clone(&l.commits), rollbacks: Arc::clone(&l.rollbacks), reverts: Arc::clone(&l.reverts) });
    let e = block_on(revert_on_cancel(work, &token, || async { Ok::<_, DomainError>(42) })).expect_err("cancelled"); assert_eq!(e.code(), "REQUEST_CANCELLED", "cancellation surfaced");
    assert_eq!(l.reverts.load(Ordering::SeqCst), 1, "drop reverted work"); assert_eq!(l.commits.load(Ordering::SeqCst), 0, "nothing committed");
    let guard = CancelGuard::new(Box::new(Ledger { commits: Arc::clone(&l.commits), rollbacks: Arc::clone(&l.rollbacks), reverts: Arc::clone(&l.reverts) })); block_on(guard.commit()).expect("commit");
    assert_eq!(l.commits.load(Ordering::SeqCst), 1, "explicit commit confirmed");
    assert_eq!(l.reverts.load(Ordering::SeqCst), 1, "confirmation did not revert"); }
