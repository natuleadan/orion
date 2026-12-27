//! Per-route response cache as a call interceptor.
//!
//! The cache key binds route prefix, tenant, format, projection
//! role, operation, and a digest of the call payload, so an entry
//! produced under one tenant or credential level can never be served
//! to another. Only responses passing
//! [`is_http_response_cacheable`]
//! are stored: never credential-bearing requests (`Authorization`,
//! `Cookie`, `X-API-Key`, `X-Internal-Token`), `Set-Cookie`
//! responses, `no-store`/`private` responses, or error statuses.
//! Store failures degrade to a plain miss (reads) or a dropped write;
//! caching never fails the call itself. Register one interceptor per
//! cacheable route (or one per pipeline) and call
//! [`ResponseCache::invalidate_prefix`] from mutation
//! handlers to drop the route's entries. Register the cache
//! innermost (last): outer interceptors then re-run on hits and
//! transform the cached base output, while registering it outermost
//! stores outer-transformed output and skips outer phases on hits.
//! Per-operation lifetimes override the interceptor-wide TTL via
//! [`ResponseCache::with_route_ttl`] (longest prefix
//! wins). Prefixes must
//! not contain `|` (invalidation is prefix-based). `CacheStore`
//! implementations must not panic; the interceptor does not isolate
//! store panics. In-process single-flight coalescing ensures concurrent
//! cold-cache misses for the same key invoke the downstream handler
//! once and share the stored result across waiting callers.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::watch;

use orion_contracts::{
    BoxFuture, CacheStore, CallContext, DomainError, OperationCall, OperationOutput, TenantScope,
};
use orion_runtime::{
    HttpCacheKey, HttpCacheMetadata, cache_read_bypassed, effective_cache_ttl_ms,
    is_http_response_cacheable, parse_cache_control, vary_blocks_storage,
};

use crate::interceptor::{InvocationInterceptor, InterceptDecision};

#[derive(Clone)]
struct InFlightLeader {
    tx: Arc<watch::Sender<bool>>,
    started_at: Instant,
}

type ShortCircuitKey = (String, [u8; 16]);

/// Conditional-invalidation predicate over a downstream output.
type InvalidationFn = Arc<dyn Fn(&OperationOutput) -> bool + Send + Sync>;

/// Response cache interceptor bound to one route prefix.
#[derive(Clone)]
pub struct ResponseCache {
    store: Arc<dyn CacheStore>,
    ttl_ms: u64,
    prefix: String,
    route_ttls: Vec<(String, u64)>,
    in_flight: Arc<Mutex<BTreeMap<String, InFlightLeader>>>,
    short_circuit_hits: Arc<Mutex<BTreeMap<ShortCircuitKey, usize>>>,
    coalesce_timeout_ms: u64,
    max_bytes: usize, invalidator: Option<InvalidationFn>, integrity: Arc<envelope::CacheIntegrityCounters>,
}

impl std::fmt::Debug for ResponseCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResponseCache")
            .field("ttl_ms", &self.ttl_ms)
            .field("prefix", &self.prefix)
            .field("route_ttls", &self.route_ttls.len())
            .finish_non_exhaustive()
    }
}

impl ResponseCache {
    /// Creates an interceptor storing entries under `{prefix}|...`.
    ///
    /// A `ttl_ms` of zero expires entries immediately (store
    /// semantics), effectively disabling hits.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::sync::Arc;
    ///
    /// use orion_contracts::CacheStore;
    /// use orion_server::ResponseCache;
    /// use orion_runtime::InMemoryCacheStore;
    ///
    /// let store: Arc<dyn CacheStore> = Arc::new(InMemoryCacheStore::new());
    /// let cache = ResponseCache::new(store, 60_000, String::from("orders:list"));
    /// assert_eq!(cache.ttl_ms(), 60_000);
    /// assert_eq!(cache.prefix(), "orders:list");
    /// ```
    #[must_use]
    pub fn new(store: Arc<dyn CacheStore>, ttl_ms: u64, prefix: String) -> Self {
        Self {
            store,
            ttl_ms,
            prefix,
            route_ttls: Vec::new(),
            in_flight: Arc::new(Mutex::new(BTreeMap::new())),
            short_circuit_hits: Arc::new(Mutex::new(BTreeMap::new())),
            coalesce_timeout_ms: 5_000,
            max_bytes: 1_048_576, invalidator: None, integrity: Arc::new(envelope::CacheIntegrityCounters::default()),
        }
    }

    /// Count of cached envelopes rejected for corruption and fallen through.
    #[must_use] pub fn corrupt_reads(&self) -> u64 { self.integrity.corrupt_reads() }
    /// Count of failed cache store writes observed by this interceptor.
    #[must_use] pub fn write_failures(&self) -> u64 { self.integrity.write_failures() }
    fn record_short_circuit(&self, cache_key: String, ctx: &CallContext) {
        let mut hits = self.short_circuit_hits.lock().unwrap_or_else(PoisonError::into_inner);
        let count = hits.entry((cache_key, *ctx.correlation_id().get().as_bytes())).or_insert(0);
        *count += 1;
    }

    fn consume_short_circuit(&self, cache_key: &str, ctx: &CallContext) -> bool {
        let mut hits = self
            .short_circuit_hits
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let key = (cache_key.to_owned(), *ctx.correlation_id().get().as_bytes());
        match hits.get_mut(&key) {
            Some(count) if *count > 1 => {
                *count -= 1;
                true
            }
            Some(_) => {
                hits.remove(&key);
                true
            }
            None => false,
        }
    }

    /// Sets the maximum time in milliseconds a follower waits on an in-flight cache fill.
    #[must_use]
    pub const fn with_coalesce_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.coalesce_timeout_ms = timeout_ms;
        self
    }

    /// Caps the encoded entry size worth storing; larger
    /// responses are served but never stored. Zero disables
    /// the cap. Default 1 MiB.
    #[must_use]
    pub const fn with_max_bytes(mut self, max_bytes: usize) -> Self {
        self.max_bytes = max_bytes;
        self
    }

    /// Conditional invalidator: `true` drops this prefix and skips storage (runs credentialed too).
    #[must_use]
    pub fn with_invalidation_predicate<F>(mut self, predicate: F) -> Self
    where
        F: Fn(&OperationOutput) -> bool + Send + Sync + 'static,
    {
        self.invalidator = Some(Arc::new(predicate));
        self
    }

    /// Overrides the entry lifetime for operations whose name starts
    /// with `operation_prefix`, over the interceptor-wide `ttl_ms`.
    ///
    /// The longest matching non-empty prefix wins (on a tie, the
    /// last registered override wins), so a broad override and a
    /// narrower one can coexist. Matching is a literal string
    /// prefix with no segment boundary: an `orders` override also
    /// matches `ordersXYZ`. Overrides are
    /// additive and opt-in: without any, every operation uses the
    /// interceptor-wide lifetime exactly as before.
    #[must_use]
    pub fn with_route_ttl(mut self, operation_prefix: impl Into<String>, ttl_ms: u64) -> Self {
        self.route_ttls.push((operation_prefix.into(), ttl_ms));
        self
    }

    /// Returns the lifetime that applies to `operation`: the
    /// longest matching route override, else the interceptor-wide
    /// `ttl_ms`.
    #[must_use]
    pub fn route_ttl_ms(&self, operation: &str) -> u64 {
        self.route_ttls
            .iter()
            .filter(|(prefix, _)| !prefix.is_empty() && operation.starts_with(prefix.as_str()))
            .max_by_key(|(prefix, _)| prefix.len())
            .map_or(self.ttl_ms, |(_, ttl_ms)| *ttl_ms)
    }

    /// Returns the configured entry lifetime in milliseconds.
    #[must_use]
    pub const fn ttl_ms(&self) -> u64 {
        self.ttl_ms
    }

    /// Returns the route prefix bound to this interceptor.
    #[must_use]
    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    /// Drops every entry under this interceptor's route prefix.
    ///
    /// # Errors
    ///
    /// Propagates the store's [`DomainError`] when invalidation fails.
    ///
    /// # Panics
    ///
    /// Propagates a panic from the store's `remove_by_prefix`.
    pub async fn invalidate_prefix(&self) -> Result<u64, DomainError> {
        self.store.remove_by_prefix(&format!("{}|", self.prefix)).await
    }

    fn key(
        &self,
        ctx: &CallContext,
        call: &OperationCall,
        headers: &std::collections::BTreeMap<String, String>,
    ) -> String {
        let tenant = match ctx.tenant() {
            TenantScope::Global => String::from("global"),
            TenantScope::Tenant(uuid) => uuid.to_string(),
            other => format!("{other:?}"),
        };
        // Content format negotiates from Accept; producers may also
        // carry an explicit format in call metadata. Both are
        // case-insensitive lookups, and the whole composite is hashed
        // so separator characters in any segment cannot shift
        // boundaries or leak operation text into store keys.
        let accept = header_value(headers, "accept");
        let format = if accept.is_empty() {
            header_value(&call.metadata, "format")
        } else {
            accept
        };
        let mut digest_input = Vec::with_capacity(call.operation.len().saturating_add(1).saturating_add(call.payload.len()));
        digest_input.extend_from_slice(call.operation.as_bytes());
        digest_input.push(0);
        digest_input.extend_from_slice(&call.payload);
        let digest = hex_encode(&orion_crypto::sha256(&digest_input));
        let query = format!("{}:{}", call.operation, digest);
        let composite = HttpCacheKey::composite(&tenant, format, &format!("{:?}", ctx.role()), &query);
        format!("{}|{}", self.prefix, hex_encode(&orion_crypto::sha256(composite.as_bytes())))
    }
}

#[path = "response_cache_envelope.rs"]
mod envelope;

use envelope::{decode_output_with_age, encode_output, hex_encode};

fn has_header(metadata: &std::collections::BTreeMap<String, String>, name: &str) -> bool {
    metadata.keys().any(|key| key.eq_ignore_ascii_case(name))
}

/// Credential-bearing surfaces the pipeline auth accepts: a request
/// carrying any of them must neither read nor populate the cache.
fn has_credential(
    headers: &std::collections::BTreeMap<String, String>,
    metadata: &std::collections::BTreeMap<String, String>,
) -> bool {
    ["authorization", "cookie", "x-api-key", "x-internal-token"]
        .iter()
        .any(|name| has_header(headers, name) || has_header(metadata, name))
}

fn header_value<'a>(
    metadata: &'a std::collections::BTreeMap<String, String>,
    name: &str,
) -> &'a str {
    metadata
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map_or("", |(_, value)| value.as_str())
}

/// Joins every case-insensitive match of `name` so a hostile second
/// `Cache-Control` value cannot hide behind a benign first one.
fn joined_header_values(
    metadata: &std::collections::BTreeMap<String, String>,
    name: &str,
) -> String {
    metadata
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
        .collect::<Vec<_>>()
        .join(",")
}


impl InvocationInterceptor for ResponseCache {
    fn before<'a>(
        &'a self,
        ctx: &'a CallContext,
        call: &'a OperationCall,
        headers: &'a std::collections::BTreeMap<String, String>,
    ) -> BoxFuture<'a, Result<InterceptDecision, DomainError>> {
        Box::pin(async move {
            // Credential-bearing calls never read the cache either:
            // their authorization context is not part of the key.
            // Checked on both real headers and producer metadata.
            if has_credential(headers, &call.metadata) {
                return Ok(InterceptDecision::Continue);
            }
            // A client forbidding reuse (`no-cache`, `no-store`, or
            // `max-age=0`) skips the read and goes straight downstream.
            let request_cc = format!(
                "{},{}",
                joined_header_values(headers, "cache-control"),
                joined_header_values(&call.metadata, "cache-control")
            );
            if cache_read_bypassed(&request_cc) {
                return Ok(InterceptDecision::Continue);
            }
            let key = self.key(ctx, call, headers);
            if let Ok(Some(bytes)) = self.store.get(&key).await {
                if let Some((mut output, age)) = decode_output_with_age(&bytes) {
                    if let Some(age_secs) = age { output.metadata.insert(String::from("age"), age_secs.to_string()); }
                    self.record_short_circuit(key, ctx);
                    return Ok(InterceptDecision::ShortCircuit(output));
                }
                self.integrity.record_corrupt_read();
            }
            let wait_rx = {
                let mut guard = self.in_flight.lock().unwrap_or_else(PoisonError::into_inner);
                let stale = guard.get(&key).is_some_and(|entry| {
                    entry.started_at.elapsed() >= Duration::from_millis(self.coalesce_timeout_ms)
                });
                if stale && let Some(old) = guard.remove(&key) {
                    let _ = old.tx.send(true);
                }
                if let Some(entry) = guard.get(&key) {
                    Some(entry.tx.subscribe())
                } else {
                    let (tx, _rx) = watch::channel(false);
                    guard.insert(
                        key.clone(),
                        InFlightLeader {
                            tx: Arc::new(tx),
                            started_at: Instant::now(),
                        },
                    );
                    None
                }
            };
            if let Some(mut rx) = wait_rx {
                let _ = tokio::time::timeout(
                    Duration::from_millis(self.coalesce_timeout_ms),
                    rx.changed(),
                )
                .await;
                if let Ok(Some(bytes)) = self.store.get(&key).await {
                    if let Some((mut output, age)) = decode_output_with_age(&bytes) {
                        if let Some(age_secs) = age { output.metadata.insert(String::from("age"), age_secs.to_string()); }
                        self.record_short_circuit(key, ctx);
                        return Ok(InterceptDecision::ShortCircuit(output));
                    }
                    self.integrity.record_corrupt_read();
                }
                // Previous leader exited without storing (e.g. error/uncacheable/drop):
                // claim leadership cleanly if the slot is empty or expired.
                let mut guard = self.in_flight.lock().unwrap_or_else(PoisonError::into_inner);
                let stale = guard.get(&key).is_some_and(|entry| {
                    entry.started_at.elapsed() >= Duration::from_millis(self.coalesce_timeout_ms)
                });
                if stale && let Some(old) = guard.remove(&key) {
                    let _ = old.tx.send(true);
                }
                guard.entry(key).or_insert_with(|| {
                    let (tx, _rx) = watch::channel(false);
                    InFlightLeader {
                        tx: Arc::new(tx),
                        started_at: Instant::now(),
                    }
                });
            }
            Ok(InterceptDecision::Continue)
        })
    }

    fn after<'a>(
        &'a self,
        ctx: &'a CallContext,
        call: &'a OperationCall,
        headers: &'a std::collections::BTreeMap<String, String>,
        outcome: &'a mut Result<OperationOutput, DomainError>,
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async move {
            let has_key = !has_credential(headers, &call.metadata);
            let key = has_key.then(|| self.key(ctx, call, headers));
            let from_short_circuit = key
                .as_deref()
                .is_some_and(|cache_key| self.consume_short_circuit(cache_key, ctx));
            // Invalidation runs on every outcome, credentialed or not; a panicking predicate means no-invalidation.
            let invalidated = !from_short_circuit && outcome.as_ref().is_ok_and(|output| {
                self.invalidator.as_ref().is_some_and(|predicate| std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| predicate(output))).unwrap_or(false))
            });
            if invalidated {
                let _ = self.invalidate_prefix().await;
            }
            if !invalidated
                && !from_short_circuit
                && let Ok(output) = outcome
                && let Some(cache_key) = key.as_deref()
            {
                let joined_cache_control =
                    joined_header_values(&output.metadata, "cache-control");
                let meta = HttpCacheMetadata {
                    has_authorization: false,
                    has_set_cookie: has_header(&output.metadata, "set-cookie"),
                    cache_control: &joined_cache_control,
                    status: output.status,
                };
                let request_cc = format!(
                    "{},{}",
                    joined_header_values(headers, "cache-control"),
                    joined_header_values(&call.metadata, "cache-control")
                );
                let request_no_store = parse_cache_control(&request_cc).no_store;
                let vary = joined_header_values(&output.metadata, "vary");
                if !request_no_store
                    && !vary_blocks_storage(&vary)
                    && is_http_response_cacheable(meta)
                    && let Some(ttl_ms) =
                        effective_cache_ttl_ms(self.route_ttl_ms(&call.operation), &joined_cache_control)
                    && let Some(encoded) = encode_output(output)
                    && (self.max_bytes == 0 || encoded.len() <= self.max_bytes)
                    && self.store.set(cache_key, &encoded, ttl_ms).await.is_err()
                {
                    self.integrity.record_write_failure();
                }
            }
            if !from_short_circuit
                && let Some(cache_key) = key
                && let Some(entry) = self
                    .in_flight
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&cache_key)
            {
                let _ = entry.tx.send(true);
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use orion_contracts::OperationOutput;

    use super::envelope::{decode_output, encode_output};

    fn output() -> OperationOutput {
        OperationOutput {
            status: 200,
            payload: b"rows".to_vec(),
            metadata: BTreeMap::from([
                (String::from("content-type"), String::from("application/json")),
                (String::from("location"), String::from("/orders/1")),
            ]),
        }
    }

    #[test]
    fn envelope_roundtrips_status_metadata_and_payload() {
        let encoded = encode_output(&output()).expect("encodable");
        let decoded = decode_output(&encoded).expect("decodable");
        assert_eq!(decoded, output());
    }

    #[test]
    fn corrupt_or_foreign_envelopes_miss() {
        assert_eq!(decode_output(&[1]), None, "truncated header");
        assert_eq!(decode_output(&[9, 0, 200, 0, 0]), None, "unknown version");
        assert_eq!(decode_output(&[1, 0]), None, "truncated status");
        let legacy = [0_u8, 200, b'r', b'o'];
        assert_eq!(decode_output(&legacy), None, "pre-version envelope rejected");
        let mut error_status = Vec::from([2_u8]);
        error_status.extend_from_slice(&0_u64.to_be_bytes());
        error_status.extend_from_slice(&500_u16.to_be_bytes());
        error_status.extend_from_slice(&0_u16.to_be_bytes());
        assert_eq!(decode_output(&error_status), None, "status >= 400 never served");
        let truncated_meta = [1_u8, 0, 200, 0, 1, 0, 5, b'a'];
        assert_eq!(decode_output(&truncated_meta), None, "truncated metadata");
    }
}
