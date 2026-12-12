//! Bounded `InMemoryCacheStore` and `TieredCache` implementing all 6 cache defenses.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

use orion_contracts::{BoxFuture, CacheStore, Clock, DomainError, EntropySource, PubSubPort};
use orion_resilience::{CallOutcome, TripGate};

pub use crate::bloom::BloomFilter;

#[derive(Debug, Clone)]
struct CacheEntry {
    value: Vec<u8>,
    expires_at_ms: u64,
}

/// Bounded in-memory [`CacheStore`] driven by an injectable [`Clock`].
#[derive(Clone)]
pub struct InMemoryCacheStore {
    entries: Arc<Mutex<BTreeMap<String, CacheEntry>>>,
    clock: Arc<dyn Clock + Send + Sync>,
    max_entries: usize,
}

impl std::fmt::Debug for InMemoryCacheStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InMemoryCacheStore")
            .field("max_entries", &self.max_entries)
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct SystemWallClock;

impl Clock for SystemWallClock {
    fn now(&self) -> orion_contracts::Timestamp {
        let millis = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
        orion_contracts::Timestamp::from_unix_millis(millis)
    }
}

impl Default for InMemoryCacheStore {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryCacheStore {
 /// Creates an [`InMemoryCacheStore`] backed by the system wall clock and a 10,000-entry cap.
    pub fn new() -> Self {
        Self::with_clock(Arc::new(SystemWallClock), 10_000)
    }

 /// Creates a deterministic [`InMemoryCacheStore`] with an explicit [`Clock`] and capacity.
    pub fn with_clock(clock: Arc<dyn Clock + Send + Sync>, max_entries: usize) -> Self {
        Self {
            entries: Arc::new(Mutex::new(BTreeMap::new())),
            clock,
            max_entries: max_entries.max(1),
        }
    }

    fn now_ms(&self) -> u64 {
        let ms = self.clock.now().to_unix_millis().unwrap_or(0);
        u64::try_from(ms.max(0)).unwrap_or(0)
    }

 /// Synchronous read helper.
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] if the internal lock is poisoned.
    pub fn get_sync(&self, key: &str) -> Result<Option<Vec<u8>>, DomainError> {
        let now = self.now_ms();
        let mut guard = self
            .entries
            .lock()
            .map_err(|_e| DomainError::new(orion_contracts::ErrorKind::Internal, "CACHE_LOCK", "lock poisoned"))?;
        if let Some(entry) = guard.get(key) {
            if now < entry.expires_at_ms {
                return Ok(Some(entry.value.clone()));
            }
            guard.remove(key);
        }
        Ok(None)
    }

 /// Synchronous write helper.
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] if the internal lock is poisoned.
    pub fn set_sync(&self, key: &str, value: &[u8], ttl_ms: u64) -> Result<(), DomainError> {
        let now = self.now_ms();
        let mut guard = self
            .entries
            .lock()
            .map_err(|_e| DomainError::new(orion_contracts::ErrorKind::Internal, "CACHE_LOCK", "lock poisoned"))?;
        guard.retain(|_, entry| now < entry.expires_at_ms);
        if !guard.contains_key(key)
            && guard.len() >= self.max_entries
            && let Some(first_key) = guard.keys().next().cloned()
        {
            guard.remove(&first_key);
        }
        guard.insert(
            String::from(key),
            CacheEntry {
                value: value.to_vec(),
                expires_at_ms: now.saturating_add(ttl_ms),
            },
        );
        Ok(())
    }

 /// Synchronous single-key removal helper.
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] if the internal lock is poisoned.
    pub(crate) fn remove_key_sync(&self, key: &str) -> Result<bool, DomainError> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_e| DomainError::new(orion_contracts::ErrorKind::Internal, "CACHE_LOCK", "lock poisoned"))?;
        Ok(guard.remove(key).is_some())
    }

 /// Synchronous prefix invalidation helper.
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] if the internal lock is poisoned.
    pub fn remove_by_prefix_sync(&self, prefix: &str) -> Result<u64, DomainError> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_e| DomainError::new(orion_contracts::ErrorKind::Internal, "CACHE_LOCK", "lock poisoned"))?;
        let keys: Vec<String> = guard
            .keys()
            .filter(|k| k.starts_with(prefix))
            .cloned()
            .collect();
        let count = u64::try_from(keys.len()).unwrap_or(u64::MAX);
        for key in keys {
            guard.remove(&key);
        }
        Ok(count)
    }
}

impl CacheStore for InMemoryCacheStore {
    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, DomainError>> {
        Box::pin(async move { self.get_sync(key) })
    }

    fn set<'a>(
        &'a self,
        key: &'a str,
        value: &'a [u8],
        ttl_ms: u64,
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async move { self.set_sync(key, value, ttl_ms) })
    }

    fn remove_by_prefix<'a>(
        &'a self,
        prefix: &'a str,
    ) -> BoxFuture<'a, Result<u64, DomainError>> {
        Box::pin(async move { self.remove_by_prefix_sync(prefix) })
    }
}

/// Composite HTTP cache key `(tenant, format, projection_role, query)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpCacheKey;

impl HttpCacheKey {
 /// Formats a tenant-isolated, role-isolated cache key.
    pub fn composite(tenant: &str, format: &str, role: &str, query: &str) -> String {
        format!("{tenant}|{format}|{role}|{query}")
    }
}

/// Metadata evaluated to decide whether an HTTP response may be stored in cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpCacheMetadata<'a> {
 /// Whether the request carried an `Authorization` header.
    pub has_authorization: bool,
 /// Whether the response carried a `Set-Cookie` header.
    pub has_set_cookie: bool,
 /// Raw `Cache-Control` header value.
    pub cache_control: &'a str,
 /// HTTP status code.
    pub status: u16,
}

/// Returns `false` when response/request carries `Authorization`, `Set-Cookie`, `no-store`, or non-2xx/3xx.
pub fn is_http_response_cacheable(meta: HttpCacheMetadata<'_>) -> bool {
    if meta.has_authorization || meta.has_set_cookie || meta.status >= 400 {
        return false;
    }
    let lower = meta.cache_control.to_ascii_lowercase();
    !lower.contains("no-store") && !lower.contains("private")
}

/// Outcome of a [`TieredCache`] lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CacheRead {
 /// Cache hit containing the decoded payload.
    Hit(Vec<u8>),
 /// Negative sentinel hit (known absent key — skip backend query).
    NegativeHit,
 /// Cache miss.
    Miss,
}

/// Two-tier cache (`L1` + optional `L2`) with all 6 cache defenses.
pub struct TieredCache<L1: CacheStore, L2: CacheStore = InMemoryCacheStore> {
    l1: L1,
    l2: Option<L2>,
    schema_version: u32,
    negative_ttl_ms: u64,
    l2_breaker: TripGate,
    pending_del_prefixes: VecDeque<String>,
    bloom: Option<BloomFilter>,
}

impl<L1: CacheStore, L2: CacheStore> std::fmt::Debug for TieredCache<L1, L2> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TieredCache")
            .field("has_l2", &self.l2.is_some())
            .field("schema_version", &self.schema_version)
            .field("pending_dels", &self.pending_del_prefixes.len())
            .finish_non_exhaustive()
    }
}

/// Identifies which cache tier supplied a raw envelope during validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CacheSource {
    /// The in-process first-level tier.
    L1,
    /// The external second-level tier.
    L2,
}

impl<L1: CacheStore> TieredCache<L1, InMemoryCacheStore> {
 /// Creates an L1-only [`TieredCache`] requiring zero external L2 stores.
    pub fn l1_only(l1: L1) -> Self {
        Self {
            l1,
            l2: None,
            schema_version: 1,
            negative_ttl_ms: 5_000,
            l2_breaker: TripGate::new(3, 15_000),
            pending_del_prefixes: VecDeque::new(),
            bloom: None,
        }
    }
}

impl<L1: CacheStore, L2: CacheStore> TieredCache<L1, L2> {
 /// Creates a two-tier [`TieredCache`] with L1, L2, and schema version `schema_version`.
    pub fn with_l2(l1: L1, l2: L2, schema_version: u32) -> Self {
        Self {
            l1,
            l2: Some(l2),
            schema_version,
            negative_ttl_ms: 5_000,
            l2_breaker: TripGate::new(3, 15_000),
            pending_del_prefixes: VecDeque::new(),
            bloom: None,
        }
    }

 /// Enables a deterministic [`BloomFilter`] for O(k) impossible-key rejection.
    #[must_use]
    pub fn with_bloom(mut self, bloom: BloomFilter) -> Self {
        self.bloom = Some(bloom);
        self
    }

 /// Reads `key` across Bloom, L1, and fail-fast L2 with schema auto-healing.
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] only on fatal L1 store lock failure; L2 failures degrade cleanly.
    pub async fn get_guarded(&mut self, key: &str, now_ms: u64) -> Result<CacheRead, DomainError> {
        if let Some(ref bloom) = self.bloom
            && !bloom.might_contain(key)
        {
            return Ok(CacheRead::Miss);
        }
        if let Some(raw) = self.l1.get(key).await? {
            return Ok(self.decode_envelope(key, &raw, CacheSource::L1).await);
        }
        let Some(ref l2) = self.l2 else {
            return Ok(CacheRead::Miss);
        };
        if self.l2_breaker.allow(now_ms, None).is_err() {
            return Ok(CacheRead::Miss);
        }
        match l2.get(key).await {
            Ok(Some(raw)) => {
                self.l2_breaker.record_outcome(CallOutcome::Success, now_ms, None);
                let decoded = self.decode_envelope(key, &raw, CacheSource::L2).await;
                if matches!(decoded, CacheRead::Hit(_)) {
                    let _ = self.l1.set(key, &raw, 30_000).await;
                }
                Ok(decoded)
            }
            Ok(None) => {
                self.l2_breaker.record_outcome(CallOutcome::Success, now_ms, None);
                Ok(CacheRead::Miss)
            }
            Err(_) => {
                self.l2_breaker
                    .record_outcome(CallOutcome::ServerFailure, now_ms, None);
                Ok(CacheRead::Miss)
            }
        }
    }

 /// Stores `value` with `±5%` TTL jitter and schema-version envelope.
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] if L1 fails.
    pub async fn set_with_jitter(
        &mut self,
        key: &str,
        value: &[u8],
        base_ttl_ms: u64,
        entropy: &mut dyn EntropySource,
    ) -> Result<(), DomainError> {
        let jittered = apply_ttl_jitter(base_ttl_ms, entropy);
        let mut env = Vec::with_capacity(5 + value.len());
        env.push(1_u8);
        env.extend_from_slice(&self.schema_version.to_le_bytes());
        env.extend_from_slice(value);
        if let Some(ref mut bloom) = self.bloom {
            bloom.insert(key);
        }
        self.l1.set(key, &env, jittered).await?;
        if let Some(ref l2) = self.l2 {
            let _ = l2.set(key, &env, jittered).await;
        }
        Ok(())
    }

 /// Stores a short-TTL negative sentinel blocking cache penetration.
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] if L1 fails.
    pub async fn set_negative(&mut self, key: &str) -> Result<(), DomainError> {
        let mut env = Vec::with_capacity(5);
        env.push(0_u8);
        env.extend_from_slice(&self.schema_version.to_le_bytes());
        if let Some(ref mut bloom) = self.bloom {
            bloom.insert(key);
        }
        self.l1.set(key, &env, self.negative_ttl_ms).await?;
        if let Some(ref l2) = self.l2 {
            let _ = l2.set(key, &env, self.negative_ttl_ms).await;
        }
        Ok(())
    }

 /// Invalidates `prefix` in L1/L2, queuing L2 `Del` retry on transient failure.
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] only if L1 invalidation fails.
    pub async fn invalidate_prefix(
        &mut self,
        prefix: &str,
        pubsub: Option<&dyn PubSubPort>,
    ) -> Result<u64, DomainError> {
        let removed = self.l1.remove_by_prefix(prefix).await?;
        if let Some(ref l2) = self.l2
            && l2.remove_by_prefix(prefix).await.is_err()
        {
            self.pending_del_prefixes.push_back(String::from(prefix));
        }
        if let Some(bus) = pubsub {
            let _ = bus.publish("cache.invalidate", prefix.as_bytes()).await;
        }
        Ok(removed)
    }

 /// Retries queued L2 prefix deletions.
    pub async fn flush_pending_deletes(&mut self) -> usize {
        let Some(ref l2) = self.l2 else {
            return 0;
        };
        let mut flushed = 0_usize;
        let count = self.pending_del_prefixes.len();
        for _ in 0..count {
            if let Some(prefix) = self.pending_del_prefixes.pop_front() {
                if l2.remove_by_prefix(&prefix).await.is_ok() {
                    flushed += 1;
                } else {
                    self.pending_del_prefixes.push_back(prefix);
                }
            }
        }
        flushed
    }

 /// Simple L1 read helper preserved for minimal callers.
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] if the underlying store fails.
    pub async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, DomainError> {
        self.l1.get(key).await
    }

 /// Simple L1 write helper preserved for minimal callers.
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] if the underlying store fails.
    pub async fn set(&self, key: &str, value: &[u8], ttl_ms: u64) -> Result<(), DomainError> {
        self.l1.set(key, value, ttl_ms).await
    }

    /// Decodes a raw envelope from the given tier, evicting corrupt entries.
    ///
    /// Returns [`CacheRead::Miss`] for short envelopes, schema mismatch or a
    /// failed underlying store; no caller-visible error is produced.
    #[must_use]
    pub async fn decode_envelope(&self, key: &str, raw: &[u8], source: CacheSource) -> CacheRead {
        if raw.len() < 5 {
            self.evict_corrupt(key, source).await;
            return CacheRead::Miss;
        }
        let ver = u32::from_le_bytes([raw[1], raw[2], raw[3], raw[4]]);
        if ver != self.schema_version {
            self.evict_corrupt(key, source).await;
            return CacheRead::Miss;
        }
        if raw[0] == 0 {
            CacheRead::NegativeHit
        } else {
            CacheRead::Hit(raw[5..].to_vec())
        }
    }

    async fn evict_corrupt(&self, key: &str, source: CacheSource) {
        let _ = self.l1.remove_by_prefix(key).await;
        if matches!(source, CacheSource::L2) && let Some(ref l2) = self.l2 {
            let _ = l2.remove_by_prefix(key).await;
        }
    }
}

/// Applies deterministic `±5%` TTL jitter using [`EntropySource`].
pub fn apply_ttl_jitter(base_ttl_ms: u64, entropy: &mut dyn EntropySource) -> u64 {
    let mut bytes = [0_u8; 8];
    entropy.fill_bytes(&mut bytes);
    let sample = u64::from_le_bytes(bytes);
    let max_delta = (base_ttl_ms / 20).max(1);
    let offset = sample % (max_delta * 2 + 1);
    base_ttl_ms.saturating_sub(max_delta).saturating_add(offset)
}
