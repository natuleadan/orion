//! Two-tier cache with guarded reads and read-through loading.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use orion_contracts::{BoxFuture, CacheStore, DomainError, EntropySource, PubSubPort};
use orion_resilience::{CallOutcome, TripGate};

use super::InMemoryCacheStore;
use crate::bloom::BloomFilter;
use crate::load_flights::{LoadBegin, LoadFlights, await_flight};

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
///
/// Clones share the in-flight load registry and a conservative global
/// invalidation epoch: an invalidation on one clone discards any in-flight
/// publication on every clone rather than publishing stale data.
#[derive(Clone)]
pub struct TieredCache<L1: CacheStore, L2: CacheStore = InMemoryCacheStore> {
    l1: L1,
    l2: Option<L2>,
    schema_version: u32,
    negative_ttl_ms: u64,
    l2_breaker: TripGate,
    pending_del_prefixes: VecDeque<String>,
    bloom: Option<BloomFilter>,
    load_flights: Arc<LoadFlights>,
    generation: Arc<AtomicU64>,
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
            load_flights: Arc::new(LoadFlights::new()),
            generation: Arc::new(AtomicU64::new(0)),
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
            load_flights: Arc::new(LoadFlights::new()),
            generation: Arc::new(AtomicU64::new(0)),
        }
    }

 /// Enables a deterministic [`BloomFilter`] for O(k) impossible-key rejection.
    #[must_use]
    pub fn with_bloom(mut self, bloom: BloomFilter) -> Self {
        self.bloom = Some(bloom);
        self
    }

    /// Returns the shared load-flight registry backing `get_or_load`.
    #[must_use]
    pub fn load_flights(&self) -> Arc<LoadFlights> {
        Arc::clone(&self.load_flights)
    }

    /// Shares `flights` with this cache so handles over the same store
    /// coalesce concurrent loads onto one leader execution.
    #[must_use]
    pub fn with_load_flights(mut self, flights: Arc<LoadFlights>) -> Self {
        self.load_flights = flights;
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
        let epoch = self.generation.load(Ordering::Acquire);
        match l2.get(key).await {
            Ok(Some(raw)) => {
                self.l2_breaker.record_outcome(CallOutcome::Success, now_ms, None);
                let decoded = self.decode_envelope(key, &raw, CacheSource::L2).await;
                if self.generation.load(Ordering::Acquire) != epoch {
                    return Ok(CacheRead::Miss);
                }
                if matches!(decoded, CacheRead::Hit(_)) {
                    let _ = self.l1.set(key, &raw, 30_000).await;
                    if self.generation.load(Ordering::Acquire) != epoch {
                        let _ = self.l1.remove_by_prefix(key).await;
                        return Ok(CacheRead::Miss);
                    }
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

 /// Read-through load: returns the cached payload or loads, stores, and returns it.
 ///
 /// Concurrent misses for the same key coalesce through [`LoadFlights`]
 /// when the caches share one registry (see [`Self::load_flights`]): the
 /// leader runs its loader, stores the payload, and publishes the outcome
 /// (success or loader error) to followers, whose loaders never run. A
 /// leader that dies without publishing closes the flight and followers
 /// observe a closed-flight error instead of hanging.
 ///
 /// If the shared invalidation epoch changes while the loader runs, the
 /// leader discards the write (evicting any raced entry), returns its value
 /// only to its own caller, and publishes `CACHE_LOAD_INVALIDATED` to
 /// followers instead of stale data; the next read recomputes.
 ///
 /// # Errors
 ///
 /// Returns the leader's loader error (shared with followers), an L1 store
 /// failure, or `NotFound` when the key is negatively cached.
    pub async fn get_or_load<'a, E: EntropySource>(
        &mut self,
        key: &str,
        ttl_ms: u64,
        now_ms: u64,
        entropy: &mut E,
        loader: impl FnOnce() -> BoxFuture<'a, Result<Vec<u8>, DomainError>>,
    ) -> Result<Vec<u8>, DomainError> {
        match self.get_guarded(key, now_ms).await? {
            CacheRead::Hit(value) => Ok(value),
            CacheRead::NegativeHit => Err(DomainError::new(
                orion_contracts::ErrorKind::NotFound,
                "CACHE_NEGATIVE",
                "key is negatively cached",
            )),
            CacheRead::Miss => match self.load_flights.begin(key) {
                LoadBegin::Follower(cell) => await_flight(&cell).await,
                LoadBegin::Leader(guard) => {
                    let epoch = self.generation.load(Ordering::Acquire);
                    let result = match loader().await {
                        Ok(value) => {
                            if self.generation.load(Ordering::Acquire) != epoch {
                                self.discard_stale_write(key).await;
                                guard.publish(Err(load_invalidated_error()));
                                return Ok(value);
                            }
                            match self.set_with_jitter(key, &value, ttl_ms, entropy).await {
                                Ok(()) => {
                                    if self.generation.load(Ordering::Acquire) != epoch {
                                        self.discard_stale_write(key).await;
                                        guard.publish(Err(load_invalidated_error()));
                                        return Ok(value);
                                    }
                                    Ok(value)
                                }
                                Err(err) => Err(err),
                            }
                        }
                        Err(err) => Err(err),
                    };
                    guard.publish(result.clone());
                    result
                }
            },
        }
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
        self.generation.fetch_add(1, Ordering::AcqRel);
        let removed = self.l1.remove_by_prefix(prefix).await?;
        if let Some(ref l2) = self.l2
            && l2.remove_by_prefix(prefix).await.is_err()
        {
            // Bounded retry queue: drop the oldest prefix beyond the cap so a
            // permanently failing L2 cannot grow memory without limit.
            while self.pending_del_prefixes.len() >= 1024 {
                self.pending_del_prefixes.pop_front();
            }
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

    async fn discard_stale_write(&self, key: &str) {
        // Bloom filters only admit false positives, never false negatives, so
        // a raced insert stays safe without removal on the conservative epoch.
        let _ = self.l1.remove_by_prefix(key).await;
        if let Some(ref l2) = self.l2 {
            let _ = l2.remove_by_prefix(key).await;
        }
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
        // The CacheStore port exposes prefix deletion only (no single-key
        // remove), so eviction is prefix-scoped: healthy neighbours sharing
        // the corrupted key as a prefix are evicted too. That over-eviction
        // is safe (they reload on next read) and bounded by the key design.
        let _ = self.l1.remove_by_prefix(key).await;
        if matches!(source, CacheSource::L2) && let Some(ref l2) = self.l2 {
            let _ = l2.remove_by_prefix(key).await;
        }
    }
}

fn load_invalidated_error() -> DomainError {
    DomainError::new(
        orion_contracts::ErrorKind::Unavailable,
        "CACHE_LOAD_INVALIDATED",
        "cache load invalidated before publication",
    )
}

/// Applies deterministic `±5%` TTL jitter using [`EntropySource`].
pub fn apply_ttl_jitter(base_ttl_ms: u64, entropy: &mut dyn EntropySource) -> u64 {
    if base_ttl_ms == 0 {
        return 0;
    }
    let mut bytes = [0_u8; 8];
    entropy.fill_bytes(&mut bytes);
    let sample = u64::from_le_bytes(bytes);
    let max_delta = (base_ttl_ms / 20).max(1);
    let offset = sample % (max_delta * 2 + 1);
    base_ttl_ms.saturating_sub(max_delta).saturating_add(offset)
}

