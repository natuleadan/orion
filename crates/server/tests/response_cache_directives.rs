//! Response cache directive handling: request bypass, response TTL caps,
//! status whitelist and `Vary` storage guard, through the public trait.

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
    ttls: Mutex<Vec<u64>>,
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
        ttl_ms: u64,
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async move {
            if self.fail {
                return Err(DomainError::new(ErrorKind::Internal, "CACHE_DOWN", "store down"));
            }
            self.ttls.lock().expect("ttls lock").push(ttl_ms);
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

fn output_with(status: u16, metadata: &[(&str, &str)]) -> OperationOutput {
    OperationOutput {
        status,
        payload: b"rows".to_vec(),
        metadata: metadata
            .iter()
            .map(|(name, value)| (String::from(*name), String::from(*value)))
            .collect(),
    }
}

#[test]
fn response_max_age_caps_the_stored_ttl() {
    run(async {
        let headers = BTreeMap::new();
        let store = std::sync::Arc::new(FakeStore::default());
        let cache = ResponseCache::new(
            std::sync::Arc::<FakeStore>::clone(&store),
            60_000,
            String::from("orders:list"),
        );
        let ctx = context(ProjectionRole::Admin, TenantScope::Global);
        let get = call("orders.list", b"x");
        let mut out = Ok(output_with(200, &[("cache-control", "public, max-age=1")]));
        let _ = cache.before(&ctx, &get, &headers).await.expect("before store");
        cache.after(&ctx, &get, &headers, &mut out).await.expect("store write");
        assert_eq!(
            *store.ttls.lock().expect("ttls lock"),
            vec![1_000],
            "stored TTL must follow the response max-age, not the configured 60s"
        );
    });
}

#[test]
fn request_no_cache_bypasses_the_read() {
    run(async {
        let headers = BTreeMap::new();
        let store = std::sync::Arc::new(FakeStore::default());
        let cache = ResponseCache::new(
            std::sync::Arc::<FakeStore>::clone(&store),
            60_000,
            String::from("orders:list"),
        );
        let ctx = context(ProjectionRole::Admin, TenantScope::Global);
        let get = call("orders.list", b"x");
        let mut out = Ok(output_with(200, &[]));
        let _ = cache.before(&ctx, &get, &headers).await.expect("before store");
        cache.after(&ctx, &get, &headers, &mut out).await.expect("store write");
        assert_eq!(store.entries.lock().expect("entries lock").len(), 1, "entry stored");
        for cc in ["no-cache", "max-age=0", "no-store"] {
            let bypass = BTreeMap::from([(String::from("cache-control"), String::from(cc))]);
            match cache.before(&ctx, &get, &bypass).await.expect("before bypass") {
                InterceptDecision::Continue => {}
                other => panic!("{cc} must bypass the read, got {other:?}"),
            }
        }
    });
}

#[test]
fn uncacheable_directives_status_and_vary_never_store() {
    run(async {
        let headers = BTreeMap::new();
        let cases: Vec<OperationOutput> = vec![
            output_with(200, &[("cache-control", "no-cache")]),
            output_with(200, &[("cache-control", "public, max-age=0")]),
            output_with(302, &[("cache-control", "public")]),
            output_with(200, &[("vary", "Accept-Language")]),
            output_with(200, &[("vary", "*")]),
        ];
        for (index, case) in cases.into_iter().enumerate() {
            let store = std::sync::Arc::new(FakeStore::default());
            let cache = ResponseCache::new(
                std::sync::Arc::<FakeStore>::clone(&store),
                60_000,
                String::from("orders:list"),
            );
            let ctx = context(ProjectionRole::Admin, TenantScope::Global);
            let get = call("orders.list", b"x");
            let mut out = Ok(case);
            let _ = cache.before(&ctx, &get, &headers).await.expect("before store");
            cache.after(&ctx, &get, &headers, &mut out).await.expect("after");
            assert!(
                store.entries.lock().expect("entries lock").is_empty(),
                "case {index} must not store"
            );
            match cache.before(&ctx, &get, &headers).await.expect("before") {
                InterceptDecision::Continue => {}
                other => panic!("case {index} must miss, got {other:?}"),
            }
        }
        // Vary: Accept is folded into the key format, so it may store.
        let store = std::sync::Arc::new(FakeStore::default());
        let cache = ResponseCache::new(
            std::sync::Arc::<FakeStore>::clone(&store),
            60_000,
            String::from("orders:list"),
        );
        let ctx = context(ProjectionRole::Admin, TenantScope::Global);
        let get = call("orders.list", b"x");
        let mut out = Ok(output_with(200, &[("vary", "Accept")]));
        let _ = cache.before(&ctx, &get, &headers).await.expect("before store");
        cache.after(&ctx, &get, &headers, &mut out).await.expect("after vary accept");
        assert_eq!(store.entries.lock().expect("entries lock").len(), 1, "Vary: Accept may store");
    });
}
