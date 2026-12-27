//! Response cache interceptor behavior through the public trait surface.

use std::collections::BTreeMap;
use std::sync::Mutex;

use orion_contracts::{
    BoxFuture, CacheStore, CallContext, CancellationToken, CorrelationId, DomainError, ErrorKind,
    OperationCall, OperationOutput, ProjectionRole, ReadConsistency, TenantScope, Uuid,
};
use orion_server::ResponseCache;
use orion_server::interceptor::{InvocationInterceptor, InterceptDecision};


#[derive(Debug, Default)]
struct FakeStore {
    entries: Mutex<BTreeMap<String, Vec<u8>>>,
    fail: bool,
}

impl CacheStore for FakeStore {
    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, DomainError>> {
        Box::pin(async move {
            if self.fail {
                return Err(DomainError::new(ErrorKind::Internal, "CACHE_DOWN", "store down"));
            }
            Ok(self.entries.lock().expect("entries lock").get(key).cloned())
        })
    }

    fn set<'a>(
        &'a self,
        key: &'a str,
        value: &'a [u8],
        _ttl_ms: u64,
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async move {
            if self.fail {
                return Err(DomainError::new(ErrorKind::Internal, "CACHE_DOWN", "store down"));
            }
            self.entries
                .lock()
                .expect("entries lock")
                .insert(String::from(key), value.to_vec());
            Ok(())
        })
    }

    fn remove_by_prefix<'a>(
        &'a self,
        prefix: &'a str,
    ) -> BoxFuture<'a, Result<u64, DomainError>> {
        Box::pin(async move {
            if self.fail {
                return Err(DomainError::new(ErrorKind::Internal, "CACHE_DOWN", "store down"));
            }
            let mut guard = self.entries.lock().expect("entries lock");
            let before = guard.len();
            guard.retain(|key, _| !key.starts_with(prefix));
            Ok(u64::try_from(before.saturating_sub(guard.len())).unwrap_or(u64::MAX))
        })
    }
}

fn context(role: ProjectionRole, tenant: TenantScope) -> CallContext {
    CallContext::new(
        tenant,
        CorrelationId::new(Uuid::from_bytes([5; 16])),
        CancellationToken::new(),
        ReadConsistency::Primary,
        role,
    )
}

fn call(operation: &str, payload: &[u8]) -> OperationCall {
    OperationCall {
        operation: String::from(operation),
        payload: payload.to_vec(),
        metadata: BTreeMap::new(),
    }
}

fn run<F>(f: F)
where
    F: std::future::Future<Output = ()>,
{
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("current-thread runtime")
        .block_on(f);
}

#[test]
fn hit_only_for_same_tenant_role_and_payload() {
    run(async {
        let headers = BTreeMap::new();
        let store = std::sync::Arc::new(FakeStore::default());
        let cache =
            ResponseCache::new(std::sync::Arc::<FakeStore>::clone(&store), 60_000, String::from("orders:list"));
        let tenant = TenantScope::Tenant(Uuid::from_bytes([1; 16]));
        let admin = context(ProjectionRole::Admin, tenant);
        let public = context(ProjectionRole::Public, tenant);
        let other_tenant = context(ProjectionRole::Admin, TenantScope::Tenant(Uuid::from_bytes([2; 16])));
        let get = call("orders.list", b"page=1");

        let mut miss = Ok(orion_contracts::OperationOutput {
            status: 200,
            payload: b"rows-A".to_vec(),
            metadata: BTreeMap::new(),
        });
        let _ = cache.before(&admin, &get, &headers).await.expect("before store");
        cache.after(&admin, &get, &headers, &mut miss).await.expect("store write");

        // Different credential level must never receive the entry.
        match cache.before(&public, &get, &headers).await.expect("before public") {
            InterceptDecision::Continue => {}
            other => panic!("public role must miss the admin entry, got {other:?}"),
        }
        match cache.before(&other_tenant, &get, &headers).await.expect("before other tenant") {
            InterceptDecision::Continue => {}
            other => panic!("foreign tenant must miss, got {other:?}"),
        }
        match cache.before(&admin, &call("orders.list", b"page=2"), &headers).await.expect("before diff payload") {
            InterceptDecision::Continue => {}
            other => panic!("different payload must miss, got {other:?}"),
        }
        match cache.before(&admin, &get, &headers).await.expect("before same") {
            InterceptDecision::ShortCircuit(output) => {
                assert_eq!(output.payload, b"rows-A");
                assert_eq!(output.status, 200);
            }
            other => panic!("same tenant/role/payload must hit, got {other:?}"),
        }
    });
}

#[test]
fn never_caches_errors_auth_set_cookie_or_no_store() {
    run(async {
        let headers = BTreeMap::new();
        let store = std::sync::Arc::new(FakeStore::default());
        let cache =
            ResponseCache::new(std::sync::Arc::<FakeStore>::clone(&store), 60_000, String::from("orders:list"));
        let ctx = context(ProjectionRole::Admin, TenantScope::Global);
        let get = call("orders.list", b"x");

        let mut server_error = Ok(orion_contracts::OperationOutput {
            status: 500,
            payload: b"boom".to_vec(),
            metadata: BTreeMap::new(),
        });
        let _ = cache.before(&ctx, &get, &headers).await.expect("before server error");
        cache.after(&ctx, &get, &headers, &mut server_error).await.expect("after");
        let mut err_outcome: Result<orion_contracts::OperationOutput, DomainError> = Err(
            DomainError::new(ErrorKind::Internal, "HANDLER", "handler failed"),
        );
        let _ = cache.before(&ctx, &get, &headers).await.expect("before error outcome");
        cache.after(&ctx, &get, &headers, &mut err_outcome).await.expect("after err");

        let mut authed = call("orders.list", b"x");
        authed.metadata.insert(String::from("Authorization"), String::from("Bearer t"));
        let mut ok = Ok(orion_contracts::OperationOutput {
            status: 200,
            payload: b"secret".to_vec(),
            metadata: BTreeMap::new(),
        });
        let _ = cache.before(&ctx, &authed, &headers).await.expect("before authed");
        cache.after(&ctx, &authed, &headers, &mut ok).await.expect("after authed");

        let mut cookie = Ok(orion_contracts::OperationOutput {
            status: 200,
            payload: b"c".to_vec(),
            metadata: BTreeMap::from([(String::from("set-cookie"), String::from("sid=1"))]),
        });
        let _ = cache.before(&ctx, &get, &headers).await.expect("before cookie");
        cache.after(&ctx, &get, &headers, &mut cookie).await.expect("after cookie");

        let mut no_store = Ok(orion_contracts::OperationOutput {
            status: 200,
            payload: b"n".to_vec(),
            metadata: BTreeMap::from([(String::from("Cache-Control"), String::from("no-store"))]),
        });
        let _ = cache.before(&ctx, &get, &headers).await.expect("before no-store");
        cache.after(&ctx, &get, &headers, &mut no_store).await.expect("after no-store");

        assert!(
            store.entries.lock().expect("entries lock").is_empty(),
            "nothing uncacheable may be stored"
        );
        match cache.before(&ctx, &get, &headers).await.expect("before") {
            InterceptDecision::Continue => {}
            other => panic!("uncacheable responses must miss, got {other:?}"),
        }
    });
}

#[test]
fn authorization_call_never_reads_cache() {
    run(async {
        let headers = BTreeMap::new();
        let store = std::sync::Arc::new(FakeStore::default());
        let cache =
            ResponseCache::new(std::sync::Arc::<FakeStore>::clone(&store), 60_000, String::from("orders:list"));
        let ctx = context(ProjectionRole::Admin, TenantScope::Global);
        let get = call("orders.list", b"x");
        let mut ok = Ok(orion_contracts::OperationOutput {
            status: 200,
            payload: b"rows".to_vec(),
            metadata: BTreeMap::new(),
        });
        let _ = cache.before(&ctx, &get, &headers).await.expect("before store");
        cache.after(&ctx, &get, &headers, &mut ok).await.expect("store");

        let mut authed = get.clone();
        authed.metadata.insert(String::from("authorization"), String::from("Bearer t"));
        match cache.before(&ctx, &authed, &headers).await.expect("before authed") {
            InterceptDecision::Continue => {}
            other => panic!("authorization calls bypass the cache read, got {other:?}"),
        }
    });
}

#[test]
fn store_failure_degrades_to_miss_and_invalidate_prefix_works() {
    run(async {
        let headers = BTreeMap::new();
        let store = std::sync::Arc::new(FakeStore { entries: Mutex::new(BTreeMap::new()), fail: true });
        let cache =
            ResponseCache::new(std::sync::Arc::<FakeStore>::clone(&store), 60_000, String::from("orders:list"));
        let ctx = context(ProjectionRole::Admin, TenantScope::Global);
        let get = call("orders.list", b"x");
        match cache.before(&ctx, &get, &headers).await.expect("before never fails") {
            InterceptDecision::Continue => {}
            other => panic!("store failure must degrade to miss, got {other:?}"),
        }
        let mut ok = Ok(orion_contracts::OperationOutput {
            status: 200,
            payload: b"rows".to_vec(),
            metadata: BTreeMap::new(),
        });
        cache.after(&ctx, &get, &headers, &mut ok).await.expect("after swallows store failure");
        assert_eq!(cache.write_failures(), 1, "failed store write must be counted");
        assert_eq!(cache.corrupt_reads(), 0, "store outage is distinct from payload corruption");

        let healthy = std::sync::Arc::new(FakeStore::default());
        let cache2 =
            ResponseCache::new(std::sync::Arc::<FakeStore>::clone(&healthy), 60_000, String::from("orders:list"));
        let mut ok2 = Ok(orion_contracts::OperationOutput {
            status: 200,
            payload: b"rows".to_vec(),
            metadata: BTreeMap::new(),
        });
        let _ = cache2.before(&ctx, &get, &headers).await.expect("before store");
        cache2.after(&ctx, &get, &headers, &mut ok2).await.expect("store");
        for value in healthy.entries.lock().expect("entries").values_mut() {
            if let Some(last) = value.last_mut() {
                *last ^= 0xFF;
            }
        }
        match cache2.before(&ctx, &get, &headers).await.expect("corrupt entry falls through") {
            InterceptDecision::Continue => {}
            other => panic!("corrupt entry must miss, got {other:?}"),
        }
        assert_eq!(cache2.corrupt_reads(), 1, "tampered envelope must increment corrupt_reads");
        assert_eq!(cache2.write_failures(), 0, "healthy store has zero write failures");
        assert!(
            healthy.entries.lock().expect("entries").is_empty(),
            "corrupt key is evicted immediately"
        );
        let mut ok3 = Ok(orion_contracts::OperationOutput {
            status: 200,
            payload: b"rows".to_vec(),
            metadata: BTreeMap::new(),
        });
        cache2.after(&ctx, &get, &headers, &mut ok3).await.expect("store again");
        assert_eq!(cache2.invalidate_prefix().await.expect("invalidate"), 1);
        match cache2.before(&ctx, &get, &headers).await.expect("before after invalidate") {
            InterceptDecision::Continue => {}
            other => panic!("invalidated prefix must miss, got {other:?}"),
        }
    });
}

#[test]
fn authorization_header_bypasses_read_and_write() {
run(async {
    let headers = BTreeMap::new();
    let store = std::sync::Arc::new(FakeStore::default());
    let cache =
        ResponseCache::new(std::sync::Arc::<FakeStore>::clone(&store), 60_000, String::from("orders:list"));
    let ctx = context(ProjectionRole::Admin, TenantScope::Global);
    let get = call("orders.list", b"x");
    let mut ok = Ok(OperationOutput {
        status: 200,
        payload: b"rows".to_vec(),
        metadata: BTreeMap::new(),
    });
    let _ = cache.before(&ctx, &get, &headers).await.expect("before store");
    cache.after(&ctx, &get, &headers, &mut ok).await.expect("store");

    let authed_headers =
        BTreeMap::from([(String::from("Authorization"), String::from("Bearer t"))]);
    match cache.before(&ctx, &get, &authed_headers).await.expect("before authed-by-header") {
        InterceptDecision::Continue => {}
        other => panic!("real Authorization header must bypass the cache read, got {other:?}"),
    }

    let cookie_headers =
        BTreeMap::from([(String::from("Cookie"), String::from("sid=abc"))]);
    match cache.before(&ctx, &get, &cookie_headers).await.expect("before cookie") {
        InterceptDecision::Continue => {}
        other => panic!("Cookie credentials must bypass the cache read too, got {other:?}"),
    }

    let mut secret = Ok(OperationOutput {
        status: 200,
        payload: b"secret-rows".to_vec(),
        metadata: BTreeMap::new(),
    });
    cache.after(&ctx, &get, &authed_headers, &mut secret).await.expect("after authed");
    match cache.before(&ctx, &get, &headers).await.expect("before unauthed") {
        InterceptDecision::ShortCircuit(output) => {
            assert_eq!(output.payload, b"rows", "authed write must not enter the cache");
        }
        other => panic!("expected the pre-auth entry, got {other:?}"),
    }
});
}

#[test]
fn accept_format_isolates_entries_and_metadata_survives_hits() {
run(async {
    let headers: BTreeMap<String, String> = BTreeMap::new();
    let store = std::sync::Arc::new(FakeStore::default());
    let cache =
        ResponseCache::new(std::sync::Arc::<FakeStore>::clone(&store), 60_000, String::from("orders:list"));
    let ctx = context(ProjectionRole::Admin, TenantScope::Global);
    let get = call("orders.list", b"x");
    let json_headers =
        BTreeMap::from([(String::from("Accept"), String::from("application/json"))]);
    let csv_headers = BTreeMap::from([(String::from("accept"), String::from("text/csv"))]);

    let mut ok = Ok(OperationOutput {
        status: 200,
        payload: b"rows".to_vec(),
        metadata: BTreeMap::from([(
            String::from("content-type"),
            String::from("application/json"),
        )]),
    });
    let _ = cache.before(&ctx, &get, &json_headers).await.expect("before store");
    cache.after(&ctx, &get, &json_headers, &mut ok).await.expect("store json");

    match cache.before(&ctx, &get, &csv_headers).await.expect("before csv") {
        InterceptDecision::Continue => {}
        other => panic!("different Accept format must miss, got {other:?}"),
    }
    match cache.before(&ctx, &get, &json_headers).await.expect("before json") {
        InterceptDecision::ShortCircuit(output) => {
            assert_eq!(
                output.metadata.get("content-type").map(String::as_str),
                Some("application/json"),
                "response metadata survives the cache roundtrip"
            );
        }
        other => panic!("same Accept format must hit, got {other:?}"),
    }
    let _ = headers;
});
}

#[test]
fn private_responses_are_never_stored() {
run(async {
    let headers = BTreeMap::new();
    let store = std::sync::Arc::new(FakeStore::default());
    let cache =
        ResponseCache::new(std::sync::Arc::<FakeStore>::clone(&store), 60_000, String::from("orders:list"));
    let ctx = context(ProjectionRole::Admin, TenantScope::Global);
    let get = call("orders.list", b"x");
    let mut ok = Ok(OperationOutput {
        status: 200,
        payload: b"rows".to_vec(),
        metadata: BTreeMap::from([(String::from("Cache-Control"), String::from("private"))]),
    });
    let _ = cache.before(&ctx, &get, &headers).await.expect("before store");
    cache.after(&ctx, &get, &headers, &mut ok).await.expect("after");
    assert!(
        store.entries.lock().expect("entries lock").is_empty(),
        "private responses must not be stored"
    );
});
}

#[test]
fn invalidate_prefix_propagates_store_errors() {
run(async {
    let store = std::sync::Arc::new(FakeStore { entries: Mutex::new(BTreeMap::new()), fail: true });
    let cache =
        ResponseCache::new(store, 60_000, String::from("orders:list"));
    let err = cache.invalidate_prefix().await.expect_err("store failure propagates");
    assert_eq!(err.code(), "CACHE_DOWN");
});
}

#[derive(Debug, Default)]
struct RecordingStore {
    ttls: Mutex<Vec<u64>>,
}

impl CacheStore for RecordingStore {
    fn get<'a>(&'a self, _key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, DomainError>> {
        Box::pin(async move { Ok(None) })
    }

    fn set<'a>(
        &'a self,
        _key: &'a str,
        _value: &'a [u8],
        ttl_ms: u64,
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async move {
            self.ttls.lock().expect("ttls lock").push(ttl_ms);
            Ok(())
        })
    }

    fn remove_by_prefix<'a>(
        &'a self,
        _prefix: &'a str,
    ) -> BoxFuture<'a, Result<u64, DomainError>> {
        Box::pin(async move { Ok(0) })
    }
}

#[test]
fn route_ttl_resolution_prefers_the_longest_matching_prefix() {
    let store: std::sync::Arc<dyn CacheStore> = std::sync::Arc::new(RecordingStore::default());
    let cache = ResponseCache::new(store, 60_000, String::from("orders"))
        .with_route_ttl("orders.", 30_000)
        .with_route_ttl("orders.list", 5_000)
        .with_route_ttl("", 1_000);

    assert_eq!(cache.route_ttl_ms("orders.list"), 5_000, "narrow override wins");
    assert_eq!(cache.route_ttl_ms("orders.get"), 30_000, "broad override applies");
    assert_eq!(cache.route_ttl_ms("users.list"), 60_000, "default applies without match");
}

#[test]
fn route_ttl_override_reaches_the_store_per_operation() {
    run(async {
        let headers = BTreeMap::new();
        let recording = std::sync::Arc::new(RecordingStore::default());
        let store: std::sync::Arc<dyn CacheStore> =
            std::sync::Arc::<RecordingStore>::clone(&recording);
        let cache = ResponseCache::new(store, 60_000, String::from("ops"))
            .with_route_ttl("orders.", 30_000)
            .with_route_ttl("orders.list", 5_000);
        let admin = context(ProjectionRole::Admin, TenantScope::Global);

        for operation in ["orders.list", "orders.get", "users.list"] {
            let request = call(operation, b"page=1");
            let mut outcome = Ok(OperationOutput {
                status: 200,
                payload: b"rows".to_vec(),
                metadata: BTreeMap::new(),
            });
            let _ = cache.before(&admin, &request, &headers).await.expect("before store");
            cache.after(&admin, &request, &headers, &mut outcome).await.expect("store write");
        }

        let recorded = recording.ttls.lock().expect("ttls lock").clone();
        assert_eq!(recorded, vec![5_000, 30_000, 60_000]);
    });
}
