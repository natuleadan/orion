//! Observable data-layer gates: drop semantics, sanitized errors and bounded access.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

mod common;

use common::{SpinFactory, SpinLock};
use orion_data::lock::Lock;

use orion_contracts::{
    ErrorTranslator, FieldDescriptor, Presence, PrimitiveKind, ProjectionRole, SchemaDescriptor,
    SchemaNode, Sensitivity, UnknownFieldsPolicy,
};
use orion_data::{
    CrudOperation, CrudPolicy, CursorRequest, FilterOp, GenericInMemoryUnitOfWork, OutboxRecord,
    OutboxStatus, QuerySpec, StandardErrorTranslator, TableContract, assert_crud_operations,
    purge_by_id, resolve_page, sign_cursor,
};

static STR_NODE: SchemaNode = SchemaNode::Primitive(PrimitiveKind::Str);
static ORDER_FIELDS: [FieldDescriptor; 1] = [FieldDescriptor {
    name: "order_id",
    alias: None,
    schema: &STR_NODE,
    presence: Presence::Required,
    sensitivity: Sensitivity::Normal,
    constraints: &[],
    default_value: None,
    min_role: ProjectionRole::Public,
}];
static ORDERS: SchemaDescriptor = SchemaDescriptor {
    name: "orders",
    unknown_fields: UnknownFieldsPolicy::Reject,
    fields: &ORDER_FIELDS,
};

fn sample_table() -> TableContract {
    TableContract {
        table_name: "orders".to_owned(),
        schema: SchemaNode::Object(&ORDERS),
        allowed_columns: vec!["order_id".to_owned()],
        soft_delete: true,
        audit_log: true,
        crud_policy: CrudPolicy::all(),
    }
}

fn sample_record() -> OutboxRecord {
    OutboxRecord {
        id: "ev-drop".to_owned(),
        aggregate_id: "ord-1".to_owned(),
        topic: "orders.created".to_owned(),
        payload: b"{}".to_vec(),
        status: OutboxStatus::Pending,
        attempts: 0,
        created_ms: 1_000,
        lease_token: None,
        leased_until_ms: None,
    }
}

#[test]
fn drop_marks_rollback_only_for_uncommitted_work() {
    let uncommitted = Arc::new(AtomicBool::new(false));
    let uncommitted_rollback = Arc::new(AtomicBool::new(false));
    {
        let uow = GenericInMemoryUnitOfWork::<SpinFactory>::with_flags(
            Arc::clone(&uncommitted),
            Arc::clone(&uncommitted_rollback),
        );
        drop(uow);
    }
    assert!(uncommitted_rollback.load(Ordering::SeqCst));

    let committed = Arc::new(AtomicBool::new(true));
    let committed_rollback = Arc::new(AtomicBool::new(false));
    {
        let uow = GenericInMemoryUnitOfWork::<SpinFactory>::with_flags(
            Arc::clone(&committed),
            Arc::clone(&committed_rollback),
        );
        drop(uow);
    }
    assert!(!committed_rollback.load(Ordering::SeqCst), "committed work must stay committed");
}

#[test]
fn drop_clears_staged_outbox_records() {
    let target = Arc::new(SpinLock::new(Vec::new()));
    let mut uow = GenericInMemoryUnitOfWork::<SpinFactory>::new();
    uow.stage_outbox(Arc::clone(&target), sample_record());
    drop(uow);
    assert!(target.lock().expect("target lock").is_empty());
}

#[test]
fn translated_errors_never_leak_sql_text() {
    let translator = StandardErrorTranslator;
    let conflict = translator.translate_code("23505");
    let body = StandardErrorTranslator::to_problem_json(&conflict);
    assert!(body.contains("ORION_DATA_CONFLICT"));
    assert!(!body.contains("SELECT"), "problem body must not echo SQL");
}

#[test]
fn camel_filters_reject_columns_outside_the_allowlist() {
    let table = sample_table();
    let mut spec = QuerySpec::new(10, 0);
    assert!(spec
        .add_camel_filter(&table, "orderId", FilterOp::Eq, "7")
        .is_ok());
    assert!(spec
        .add_camel_filter(&table, "apiSecret", FilterOp::Eq, "x")
        .is_err());
}

#[test]
fn gated_access_helpers_are_observable() {
    let key = b"data-key";
    let token = sign_cursor(key, &64_u64.to_le_bytes());
    let request = CursorRequest::new(5, Some(token));
    let page = resolve_page(&request, key).expect("signed cursor");
    assert_eq!(page.effective_offset(), 64);
    assert_eq!(page.effective_limit(), 5);

    assert!(assert_crud_operations(&CrudPolicy::all()).is_ok());
    let read_only = CrudPolicy::from_operations(&[CrudOperation::Read]);
    assert!(assert_crud_operations(&read_only).is_err());

    let mut rows = vec![(1_u64, "a"), (2, "b")];
    assert!(purge_by_id(&mut rows, 1));
    assert_eq!(rows, vec![(2, "b")]);
}
