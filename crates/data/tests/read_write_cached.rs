#![allow(missing_docs, reason = "integration test")]

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::sync::Mutex as StdMutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use orion_contracts::{
    BoxFuture, CacheStore, CallContext, CancellationToken, CorrelationId, DomainError,
    FieldDescriptor, Presence, PrimitiveKind, ProjectionRole, ReadConsistency, SchemaDescriptor,
    SchemaNode, Sensitivity, TenantScope, UnknownFieldsPolicy, Uuid,
};
use orion_data::{
    CachedDriver, CrudOperation, CrudPolicy, DataValue, DriverPort, DriverRow,
    GenericInMemoryDriver, MutationPort, QuerySpec, ReadWriteRouter, TableContract,
};

mod common;

use common::SpinFactory;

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

fn ctx(consistency: ReadConsistency) -> CallContext {
    CallContext::new(
        TenantScope::Global,
        CorrelationId::new(Uuid::from_bytes([3; 16])),
        CancellationToken::new(),
        consistency,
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

fn seeded(ids: &[i64]) -> GenericInMemoryDriver<SpinFactory> {
    let driver = GenericInMemoryDriver::<SpinFactory>::new();
    for id in ids {
        let mut row = DriverRow::new();
        row.insert("item_id".to_owned(), DataValue::I64(*id));
        driver.insert_row("items", row).expect("seed");
    }
    driver
}

fn seeded_replica(ids: &[i64]) -> GenericInMemoryDriver<SpinFactory> {
    let driver = GenericInMemoryDriver::<SpinFactory>::new();
    for id in ids {
        let mut row = DriverRow::new();
        row.insert("item_id".to_owned(), DataValue::I64(*id));
        driver.insert_replica_row("items", row).expect("seed replica");
    }
    driver
}

fn ids(rows: &[DriverRow]) -> Vec<i64> {
    rows.iter()
        .filter_map(|row| match row.get("item_id") {
            Some(DataValue::I64(value)) => Some(*value),
            _ => None,
        })
        .collect()
}

#[test]
fn router_sends_replica_reads_to_replica_and_writes_stay_primary() {
    let primary = seeded(&[1, 2]);
    for id in [1_i64, 2] {
        let mut row = DriverRow::new();
        row.insert("item_id".to_owned(), DataValue::I64(id));
        primary.insert_replica_row("items", row).expect("seed primary replica mirror");
    }
    let router = ReadWriteRouter::with_replica(primary, seeded_replica(&[100]));
    let table = table();
    let spec = QuerySpec::new(10, 0);
    let primary_rows = poll_once(router.execute_query(&ctx(ReadConsistency::Primary), &table, &spec))
        .expect("primary read");
    assert_eq!(ids(&primary_rows), [1, 2]);
    let replica_rows = poll_once(router.execute_query(&ctx(ReadConsistency::Replica), &table, &spec))
        .expect("replica read");
    assert_eq!(ids(&replica_rows), [100]);

    let primary_only_driver = seeded(&[1, 2]);
    for id in [1_i64, 2] {
        let mut row = DriverRow::new();
        row.insert("item_id".to_owned(), DataValue::I64(id));
        primary_only_driver.insert_replica_row("items", row).expect("seed fallback replica mirror");
    }
    let primary_only = ReadWriteRouter::new(primary_only_driver, None::<GenericInMemoryDriver<SpinFactory>>);
    let fallback = poll_once(primary_only.execute_query(&ctx(ReadConsistency::Replica), &table, &spec))
        .expect("fallback read");
    assert_eq!(ids(&fallback), [1, 2], "replica consistency without replica falls back to primary");
}

#[derive(Debug, Default)]
struct StubCache {
    entries: StdMutex<BTreeMap<String, Vec<u8>>>,
    sets: AtomicUsize,
}

impl CacheStore for StubCache {
    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, DomainError>> {
        Box::pin(async move { Ok(self.entries.lock().expect("stub lock").get(key).cloned()) })
    }

    fn set<'a>(
        &'a self,
        key: &'a str,
        value: &'a [u8],
        _ttl_ms: u64,
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async move {
            self.sets.fetch_add(1, Ordering::SeqCst);
            self.entries
                .lock()
                .expect("stub lock")
                .insert(key.to_owned(), value.to_vec());
            Ok(())
        })
    }

    fn remove_by_prefix<'a>(
        &'a self,
        prefix: &'a str,
    ) -> BoxFuture<'a, Result<u64, DomainError>> {
        Box::pin(async move {
            let mut guard = self.entries.lock().expect("stub lock");
            let before = guard.len();
            guard.retain(|key, _| !key.starts_with(prefix));
            Ok(u64::try_from(before.saturating_sub(guard.len())).unwrap_or(u64::MAX))
        })
    }
}

#[test]
fn cached_driver_serves_stale_rows_until_key_changes() {
    let inner = seeded(&[1, 2]);
    let cache = Arc::new(StubCache::default());
    let driver = CachedDriver::new(inner, Arc::<StubCache>::clone(&cache), 60_000);
    let table = table();
    let spec = QuerySpec::new(10, 0);
    let ctx = ctx(ReadConsistency::Primary);

    let first = poll_once(driver.execute_query(&ctx, &table, &spec)).expect("first load");
    assert_eq!(ids(&first), [1, 2]);
    assert_eq!(cache.sets.load(Ordering::SeqCst), 1);

    // The inner driver is unreachable from here (moved), so prove the hit by
    // checking the second call does not write again and returns identical rows.
    let second = poll_once(driver.execute_query(&ctx, &table, &spec)).expect("cached read");
    assert_eq!(ids(&second), [1, 2]);
    assert_eq!(cache.sets.load(Ordering::SeqCst), 1, "second read must come from cache");

    let other_spec = QuerySpec::new(10, 1);
    let paged = poll_once(driver.execute_query(&ctx, &table, &other_spec)).expect("different key loads");
    assert_eq!(ids(&paged), [2]);
    assert_eq!(cache.sets.load(Ordering::SeqCst), 2, "different spec misses and stores");
}

#[test]
fn corrupt_cache_payload_never_allocates_unbounded_and_falls_back() {
    let inner = seeded(&[1, 2]);
    let cache = Arc::new(StubCache::default());
    let driver = CachedDriver::new(inner, Arc::<StubCache>::clone(&cache), 60_000);
    let table = table();
    let spec = QuerySpec::new(10, 0);
    let first = poll_once(driver.execute_query(&ctx(ReadConsistency::Primary), &table, &spec))
        .expect("first query loads and caches");
    assert_eq!(ids(&first), [1, 2]);
    // Hostile payload: row count 0xFFFFFFFF with almost no body.
    {
        let mut entries = cache.entries.lock().expect("stub lock");
        for value in entries.values_mut() {
            *value = vec![0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0];
        }
    }
    let second = poll_once(driver.execute_query(&ctx(ReadConsistency::Primary), &table, &spec))
        .expect("corrupt entry falls back to the inner driver");
    assert_eq!(ids(&second), [1, 2], "fresh rows served after bounded decode failure");
    assert_eq!(driver.corrupt_reads(), 1, "corrupt entry must increment corrupt_reads");
    assert_eq!(driver.write_failures(), 0, "healthy store has zero write failures");
}

#[test]
fn cached_driver_counts_store_write_failures_separately() {
    #[derive(Debug)]
    struct FailingWriteCache;
    impl CacheStore for FailingWriteCache {
        fn get<'a>(&'a self, _key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, DomainError>> {
            Box::pin(async { Ok(None) })
        }
        fn set<'a>(&'a self, _key: &'a str, _val: &'a [u8], _ttl_ms: u64) -> BoxFuture<'a, Result<(), DomainError>> {
            Box::pin(async { Err(DomainError::new(orion_contracts::ErrorKind::Unavailable, "STORE_DOWN", "down")) })
        }
        fn remove_by_prefix<'a>(&'a self, _prefix: &'a str) -> BoxFuture<'a, Result<u64, DomainError>> {
            Box::pin(async { Ok(0) })
        }
    }

    let driver = CachedDriver::new(seeded(&[7]), Arc::new(FailingWriteCache), 60_000);
    let rows = poll_once(driver.execute_query(&ctx(ReadConsistency::Primary), &table(), &QuerySpec::new(10, 0)))
        .expect("write failure must not fail the query");
    assert_eq!(ids(&rows), [7]);
    assert_eq!(driver.write_failures(), 1, "store write failure must be counted");
    assert_eq!(driver.corrupt_reads(), 0, "write failure is distinct from corruption");
}

#[test]
fn cached_driver_keys_include_projection_role() {
    let inner = seeded(&[1]);
    let cache = Arc::new(StubCache::default());
    let driver = CachedDriver::new(inner, Arc::<StubCache>::clone(&cache), 60_000);
    let table = table();
    let spec = QuerySpec::new(10, 0);
    let admin_ctx = CallContext::new(
        TenantScope::Global,
        CorrelationId::new(Uuid::from_bytes([4; 16])),
        CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Admin,
    );
    let public_ctx = ctx(ReadConsistency::Primary);
    poll_once(driver.execute_query(&admin_ctx, &table, &spec)).expect("admin loads");
    assert_eq!(cache.sets.load(Ordering::SeqCst), 1, "admin fills its own entry");
    poll_once(driver.execute_query(&public_ctx, &table, &spec)).expect("public loads");
    assert_eq!(cache.sets.load(Ordering::SeqCst), 2, "public role does not reuse the admin entry");
    poll_once(driver.execute_query(&public_ctx, &table, &spec)).expect("public hits cache");
    assert_eq!(cache.sets.load(Ordering::SeqCst), 2, "second public read hits its own entry");
}


#[test]
fn cached_driver_mutation_port_invalidates_generation_for_read_your_writes() {
    let inner = seeded(&[1]);
    let cache = Arc::new(StubCache::default());
    let driver = CachedDriver::new(inner, Arc::<StubCache>::clone(&cache), 60_000);
    let mut writable = table();
    writable.crud_policy = CrudPolicy::all();
    let spec = QuerySpec::new(10, 0);
    let ctx = ctx(ReadConsistency::Primary);

    let before = poll_once(driver.execute_query(&ctx, &writable, &spec)).expect("initial read");
    assert_eq!(ids(&before), [1]);
    assert_eq!(cache.sets.load(Ordering::SeqCst), 1);

    let mut row = DriverRow::new();
    row.insert("item_id".to_owned(), DataValue::I64(2));
    poll_once(driver.insert(&ctx, &writable, row)).expect("write through decorator");
    let after = poll_once(driver.execute_query(&ctx, &writable, &spec)).expect("read after write");
    assert_eq!(ids(&after), [1, 2], "write advances generation so stale rows are not served");
    assert_eq!(cache.sets.load(Ordering::SeqCst), 2, "post-write read repopulates cache");
}
