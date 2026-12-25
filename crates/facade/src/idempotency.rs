//! Opt-in HTTP `Idempotency-Key` middleware wrapper over [`IdempotencyStore`].

use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;

use orion_contracts::{
    BoxFuture, CallContext, DomainError, ErrorKind, IdempotencyStore, OperationCall,
    OperationInvoker, OperationOutput, StoredIdempotencyReplay,
};

pub(crate) const MAX_KEY_BYTES: usize = 256;

/// Maximum replay payload handed to [`IdempotencyStore::complete`]
/// (mirrors the resilience guard default; oversized outputs stay local-only).
const MAX_STORED_REPLAY_BYTES: usize = 1_048_576;

/// Outcome of the shared idempotency gating decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum IdempotencyParticipation {
    /// Safe method: never participates, whatever key was supplied.
    Skip,
    /// Unsafe method without a key: does not participate.
    Absent,
    /// Unsafe method with a valid trimmed key.
    Present(String),
    /// Unsafe method with an empty or overlong key: rejected with `400`.
    Invalid,
}

/// Single gating rule shared by the pipeline and [`IdempotencyInvoker`]:
/// unsafe methods (outside `GET`/`HEAD`/`OPTIONS`, case-insensitive) with a
/// present, non-empty key of at most `max_key_bytes` participate.
pub(crate) fn idempotency_participation(
    method: &str,
    key: Option<&str>,
    max_key_bytes: usize,
) -> IdempotencyParticipation {
    if !is_unsafe_method(method) {
        return IdempotencyParticipation::Skip;
    }
    match key {
        None => IdempotencyParticipation::Absent,
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.len() > max_key_bytes {
                IdempotencyParticipation::Invalid
            } else {
                IdempotencyParticipation::Present(String::from(trimmed))
            }
        }
    }
}

fn is_sensitive_replay_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("set-cookie")
        || name.eq_ignore_ascii_case("authorization")
        || name.eq_ignore_ascii_case("proxy-authorization")
        || name.eq_ignore_ascii_case("cookie")
}

/// Whether `method` is unsafe (participation-eligible), case-insensitively.
pub(crate) fn is_unsafe_method(method: &str) -> bool {
    !(method.eq_ignore_ascii_case("GET")
        || method.eq_ignore_ascii_case("HEAD")
        || method.eq_ignore_ascii_case("OPTIONS"))
}

/// Configuration for [`IdempotencyInvoker`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdempotencyConfig {
    ttl_ms: u64,
    max_cached_entries: usize,
    require_key: bool,
    header_name: String, max_key_bytes: usize, max_stored_replay_bytes: usize,
}

impl Default for IdempotencyConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl IdempotencyConfig {
    /// Creates the default idempotency configuration (`60_000` ms TTL, `4096` cached responses, optional key).
    #[must_use]
    pub fn new() -> Self {
        Self {
            ttl_ms: 60_000,
            max_cached_entries: 4096,
            require_key: false,
            header_name: String::from("idempotency-key"), max_key_bytes: MAX_KEY_BYTES, max_stored_replay_bytes: MAX_STORED_REPLAY_BYTES,
        }
    }

    /// Sets the lease time-to-live passed to [`IdempotencyStore::try_claim`].
    #[must_use]
    pub const fn with_ttl_ms(mut self, ttl_ms: u64) -> Self {
        self.ttl_ms = if ttl_ms == 0 { 1 } else { ttl_ms };
        self
    }

    /// Bounds the number of cached responses kept in memory for identical replays.
    #[must_use]
    pub const fn with_max_cached_entries(mut self, max_cached_entries: usize) -> Self {
        self.max_cached_entries = if max_cached_entries == 0 {
            1
        } else {
            max_cached_entries
        };
        self
    }

    /// Rejects mutating requests that omit the idempotency header.
    #[must_use]
    pub const fn require_key(mut self) -> Self {
        self.require_key = true;
        self
    }

    /// Sets the maximum accepted idempotency key length in bytes (default 256).
    #[must_use]
    pub const fn with_max_key_bytes(mut self, max_key_bytes: usize) -> Self {
        self.max_key_bytes = max_key_bytes;
        self
    }

    /// Sets the maximum stored replay payload in bytes (default 1 MiB).
    #[must_use]
    pub const fn with_max_stored_replay_bytes(mut self, max_stored_replay_bytes: usize) -> Self {
        self.max_stored_replay_bytes = max_stored_replay_bytes;
        self
    }

    /// Overrides the inbound HTTP header name (matched case-insensitively).
    #[must_use]
    pub fn with_header_name(mut self, name: &str) -> Self {
        self.header_name = name.to_ascii_lowercase();
        self
    }
}

#[derive(Debug, Clone)]
struct CachedEntry {
    fingerprint: [u8; 32],
    output: OperationOutput,
}

#[derive(Default)]
struct ResponseCache {
    entries: BTreeMap<String, CachedEntry>,
    order: VecDeque<String>,
}

impl ResponseCache {
    fn get(&self, key: &str) -> Option<CachedEntry> {
        self.entries.get(key).cloned()
    }

    fn insert(&mut self, key: String, entry: CachedEntry, cap: usize) {
        if !self.entries.contains_key(&key) {
            while self.order.len() >= cap {
                if let Some(oldest) = self.order.pop_front() {
                    self.entries.remove(&oldest);
                }
            }
            self.order.push_back(key.clone());
        }
        self.entries.insert(key, entry);
    }
}

/// [`OperationInvoker`] wrapper enforcing `Idempotency-Key` semantics for `POST`, `PUT`, and `PATCH`.
pub struct IdempotencyInvoker<I, S> {
    inner: I,
    store: S,
    config: IdempotencyConfig,
    cache: Mutex<ResponseCache>,
}

impl<I: core::fmt::Debug, S: core::fmt::Debug> core::fmt::Debug for IdempotencyInvoker<I, S> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("IdempotencyInvoker")
            .field("inner", &self.inner)
            .field("store", &self.store)
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl<I, S> IdempotencyInvoker<I, S> {
    /// Wraps `inner` with an [`IdempotencyStore`] and `config`.
    #[must_use]
    pub fn new(inner: I, store: S, config: IdempotencyConfig) -> Self {
        Self {
            inner,
            store,
            config,
            cache: Mutex::new(ResponseCache::default()),
        }
    }

    fn operation_method(operation: &str) -> &str {
        operation.split_once(' ').map_or("GET", |(method, _)| method)
    }

    fn extract_key<'a>(&self, metadata: &'a BTreeMap<String, String>) -> Option<&'a str> {
        for (k, v) in metadata {
            if let Some(hdr) = k.strip_prefix("http.header.")
                && hdr.eq_ignore_ascii_case(&self.config.header_name)
            {
                return Some(v.as_str());
            }
        }
        metadata
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(&self.config.header_name))
            .map(|(_, v)| v.as_str())
    }

    /// SHA-256 over the scoped key concatenated with the payload: the same
    /// derivation backs the local cache and the distributed store record.
    fn payload_fingerprint(scoped_key: &str, payload: &[u8]) -> [u8; 32] {
        let mut material = Vec::with_capacity(scoped_key.len() + payload.len());
        material.extend_from_slice(scoped_key.as_bytes());
        material.extend_from_slice(payload);
        orion_crypto::sha256(&material)
    }

    fn strip_sensitive_metadata(
        metadata: &BTreeMap<String, String>,
    ) -> BTreeMap<String, String> {
        metadata
            .iter()
            .filter(|(name, _)| !is_sensitive_replay_header(name))
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect()
    }

}

/// Polls `get` until the in-flight claim completes or `ttl_ms` elapses.
///
/// Returns `Ok(Some(_))` for a fingerprint-matching replay, `Ok(None)`
/// when the deadline expires first, `Err` with code
/// `IDEMPOTENCY_STORE_UNSUPPORTED` when the store cannot serve reads
/// (the caller then falls back to the local cache), and `Err` with
/// `IDEMPOTENCY_PAYLOAD_MISMATCH` on fingerprint conflict.
async fn wait_for_replay<S: IdempotencyStore>(
    store: &S,
    ctx: &CallContext,
    scoped_key: &str,
    fingerprint: &[u8; 32],
    ttl_ms: u64,
) -> Result<Option<OperationOutput>, DomainError> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(ttl_ms);
    loop {
        if ctx.cancellation().is_cancelled() {
            return Err(DomainError::new(
                ErrorKind::Cancelled,
                "IDEMPOTENCY_CANCELLED",
                "idempotency wait cancelled",
            ));
        }
        match store.get(scoped_key).await {
            Ok(Some(replay)) => {
                if replay.fingerprint != *fingerprint {
                    return Err(DomainError::new(
                        ErrorKind::Conflict,
                        "IDEMPOTENCY_PAYLOAD_MISMATCH",
                        "idempotency key reused with a different request payload",
                    ));
                }
                return Ok(Some(OperationOutput {
                    status: replay.status,
                    payload: replay.payload,
                    metadata: replay.metadata,
                }));
            }
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    return Ok(None);
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            Err(error) => return Err(error),
        }
    }
}


impl<I: OperationInvoker, S: IdempotencyStore> IdempotencyInvoker<I, S> {
    /// Executes the claimed request, completes the store record (and the
    /// local cache) on success, and releases the claim on handler error.
    async fn execute_claimed(
        &self,
        ctx: &CallContext,
        call: OperationCall,
        scoped_key: String,
        fingerprint: [u8; 32],
    ) -> Result<OperationOutput, DomainError> {
        match self.inner.invoke(ctx, call).await {
            Ok(output) => {
                if output.payload.len() <= self.config.max_stored_replay_bytes {
                    let replay = StoredIdempotencyReplay {
                        fingerprint,
                        status: output.status,
                        payload: output.payload.clone(),
                        metadata: Self::strip_sensitive_metadata(&output.metadata),
                    };
                    // An unsupported store must not fail a successful
                    // operation; the local cache still replays.
                    let _ignored = self
                        .store
                        .complete(&scoped_key, replay, self.config.ttl_ms)
                        .await;
                }
                if let Ok(mut guard) = self.cache.lock() {
                    guard.insert(
                        scoped_key,
                        CachedEntry {
                            fingerprint,
                            output: output.clone(),
                        },
                        self.config.max_cached_entries,
                    );
                }
                Ok(output)
            }
            Err(error) => {
                let _ignored = self.store.release(&scoped_key).await;
                Err(error)
            }
        }
    }
}

impl<I, S> OperationInvoker for IdempotencyInvoker<I, S>
where
    I: OperationInvoker,
    S: IdempotencyStore,
{
    fn invoke<'a>(
        &'a self,
        ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            let supplied_key = self.extract_key(&call.metadata).map(String::from);
            let trimmed = match idempotency_participation(
                Self::operation_method(&call.operation),
                supplied_key.as_deref(),
                self.config.max_key_bytes,
            ) {
                IdempotencyParticipation::Skip => return self.inner.invoke(ctx, call).await,
                IdempotencyParticipation::Absent => {
                    if self.config.require_key {
                        return Err(DomainError::new(
                            ErrorKind::InvalidInput,
                            "IDEMPOTENCY_KEY_REQUIRED",
                            "idempotency key header is required for this operation",
                        ));
                    }
                    return self.inner.invoke(ctx, call).await;
                }
                IdempotencyParticipation::Invalid => {
                    return Err(DomainError::new(
                        ErrorKind::InvalidInput,
                        "IDEMPOTENCY_KEY_INVALID",
                        "idempotency key must be non-empty and within the configured length",
                    ));
                }
                IdempotencyParticipation::Present(trimmed) => trimmed,
            };
            let scoped_key = format!("{}:{trimmed}", call.operation);
            let fingerprint = Self::payload_fingerprint(&scoped_key, &call.payload);
            let claimed = self.store.try_claim(&scoped_key, self.config.ttl_ms).await?;
            if claimed {
                return self.execute_claimed(ctx, call, scoped_key, fingerprint).await;
            }
            match wait_for_replay(&self.store, ctx, &scoped_key, &fingerprint, self.config.ttl_ms).await {
                Ok(Some(mut replayed)) => {
                    replayed
                        .metadata
                        .insert(String::from("x-idempotent-replayed"), String::from("true"));
                    return Ok(replayed);
                }
                Ok(None) => {
                    return Err(DomainError::new(
                        ErrorKind::Conflict,
                        "IDEMPOTENCY_IN_FLIGHT",
                        "request with this idempotency key is currently in flight",
                    ));
                }
                Err(error) if error.code() != "IDEMPOTENCY_STORE_UNSUPPORTED" => return Err(error),
                Err(_unsupported) => {}
            }
            let cached = self
                .cache
                .lock()
                .ok()
                .and_then(|guard| guard.get(&scoped_key));
            match cached {
                Some(entry) if entry.fingerprint == fingerprint => {
                    let mut replayed = entry.output;
                    replayed
                        .metadata
                        .insert(String::from("x-idempotent-replayed"), String::from("true"));
                    Ok(replayed)
                }
                Some(_) => Err(DomainError::new(
                    ErrorKind::Conflict,
                    "IDEMPOTENCY_PAYLOAD_MISMATCH",
                    "idempotency key reused with a different request payload",
                )),
                None => Err(DomainError::new(
                    ErrorKind::Conflict,
                    "IDEMPOTENCY_IN_FLIGHT",
                    "request with this idempotency key is currently in flight",
                )),
            }
        })
    }
}

#[cfg(test)]
mod config_cap_tests {
    use super::{IdempotencyConfig, IdempotencyParticipation, idempotency_participation};

    #[test]
    fn key_length_cap_is_caller_supplied() {
        assert_eq!(idempotency_participation("POST", Some("12345"), 4), IdempotencyParticipation::Invalid, "over the chosen cap");
        assert_eq!(idempotency_participation("POST", Some("12345"), 8), IdempotencyParticipation::Present(String::from("12345")), "within the chosen cap");
        let config = IdempotencyConfig::new().with_max_key_bytes(4).with_max_stored_replay_bytes(99);
        assert_eq!(idempotency_participation("POST", Some("12345"), config.max_key_bytes), IdempotencyParticipation::Invalid);
    }
}
