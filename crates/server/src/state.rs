//! Application-scoped value store and its storage-backed sibling.
//!
//! [`AppState`] is an in-process, thread-safe string→value bag for
//! application-lifetime values. [`NamespacedStateStore`] persists values as
//! bytes in a `CacheStore` under a key
//! prefix, with JSON helpers for structured payloads.

use std::any::Any;
use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use orion_contracts::{BoxFuture, CacheStore, DomainError, ErrorKind};
use orion_codec::JsonValue;

/// Thread-safe application-lifetime value bag keyed by string.
///
/// Values are stored as `Arc<dyn Any>`; retrieval downcasts to the
/// requested cloneable type.
#[derive(Debug, Default)]
pub struct AppState {
    values: RwLock<BTreeMap<String, Arc<dyn Any + Send + Sync>>>,
}

impl AppState {
    /// Creates an empty state bag.
    #[must_use]
    pub const fn new() -> Self {
        Self { values: RwLock::new(BTreeMap::new()) }
    }

    /// Stores `value` under `key`, replacing any previous entry.
    ///
    /// # Panics
    ///
    /// Panics when the state lock is poisoned.
    pub fn set<V>(&self, key: impl Into<String>, value: V)
    where
        V: Any + Send + Sync + 'static,
    {
        let mut guard = self.values.write().expect("app state lock poisoned");
        guard.insert(key.into(), Arc::new(value));
    }

    /// Returns a clone of the value stored under `key` as `T`, when present
    /// and of the requested type.
    ///
    /// # Panics
    ///
    /// Panics when the state lock is poisoned.
    #[must_use]
    pub fn get<T>(&self, key: &str) -> Option<T>
    where
        T: Clone + Any + Send + Sync + 'static,
    {
        let erased = {
            let guard = self.values.read().expect("app state lock poisoned");
            guard.get(key).cloned()?
        };
        erased.downcast_ref::<T>().cloned()
    }

    /// Returns the value stored under `key` as `T`.
    ///
    /// # Panics
    ///
    /// Panics when `key` is absent or holds a different type, or when the
    /// state lock is poisoned.
    #[must_use]
    pub fn expect_value<T>(&self, key: &str) -> T
    where
        T: Clone + Any + Send + Sync + 'static,
    {
        self.get(key).unwrap_or_else(|| panic!("app state has no value of the requested type for key: {key}"))
    }

    /// Returns `true` when `key` is present.
    ///
    /// # Panics
    ///
    /// Panics when the state lock is poisoned.
    #[must_use]
    pub fn has(&self, key: &str) -> bool {
        self.values.read().expect("app state lock poisoned").contains_key(key)
    }

    /// Removes `key`, returning `true` when an entry was present.
    ///
    /// # Panics
    ///
    /// Panics when the state lock is poisoned.
    pub fn delete(&self, key: &str) -> bool {
        self.values.write().expect("app state lock poisoned").remove(key).is_some()
    }

    /// Removes every entry.
    ///
    /// # Panics
    ///
    /// Panics when the state lock is poisoned.
    pub fn reset(&self) {
        self.values.write().expect("app state lock poisoned").clear();
    }

    /// Returns the sorted keys currently stored.
    ///
    /// # Panics
    ///
    /// Panics when the state lock is poisoned.
    #[must_use]
    pub fn keys(&self) -> Vec<String> {
        self.values.read().expect("app state lock poisoned").keys().cloned().collect()
    }

    /// Returns the number of stored entries.
    ///
    /// # Panics
    ///
    /// Panics when the state lock is poisoned.
    #[must_use]
    pub fn len(&self) -> usize {
        self.values.read().expect("app state lock poisoned").len()
    }

    /// Returns `true` when no entries are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Storage-backed counterpart of [`AppState`]: values persist as bytes in a
/// [`CacheStore`] under a fixed key prefix.
#[derive(Clone)]
pub struct NamespacedStateStore {
    store: Arc<dyn CacheStore>,
    prefix: String,
}

impl core::fmt::Debug for NamespacedStateStore {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.debug_struct("NamespacedStateStore").field("prefix", &self.prefix).finish_non_exhaustive()
    }
}

impl NamespacedStateStore {
    /// Creates a store view over `store` namespaced by `prefix`.
    #[must_use]
    pub fn new(store: Arc<dyn CacheStore>, prefix: impl Into<String>) -> Self {
        Self { store, prefix: prefix.into() }
    }

    fn namespaced(&self, key: &str) -> String {
        format!("{}\u{1}{key}", self.prefix.trim_end_matches(':'))
    }

    fn namespace_prefix(&self) -> String {
        format!("{}\u{1}", self.prefix.trim_end_matches(':'))
    }

    /// Stores raw `value` bytes under `key` for `ttl_ms`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when the backing store fails.
    pub fn set_bytes<'a>(
        &'a self,
        key: &'a str,
        value: &'a [u8],
        ttl_ms: u64,
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        let namespaced = self.namespaced(key);
        Box::pin(async move { self.store.set(&namespaced, value, ttl_ms).await })
    }

    /// Fetches raw bytes stored under `key`, when present and unexpired.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when the backing store fails.
    pub fn get_bytes<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, DomainError>> {
        let namespaced = self.namespaced(key);
        Box::pin(async move { self.store.get(&namespaced).await })
    }

    /// Returns `true` when `key` is present and unexpired.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when the backing store fails.
    pub async fn has(&self, key: &str) -> Result<bool, DomainError> {
        Ok(self.get_bytes(key).await?.is_some())
    }

    /// Removes `key` (expires it immediately in the backing store).
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when the backing store fails.
    pub async fn delete(&self, key: &str) -> Result<(), DomainError> {
        self.set_bytes(key, &[], 0).await
    }

    /// Removes every key under this store's namespace.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when the backing store fails.
    pub async fn reset(&self) -> Result<u64, DomainError> {
        let prefix = self.namespace_prefix();
        self.store.remove_by_prefix(&prefix).await
    }

    /// Stores `value` as JSON text under `key` for `ttl_ms`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when serialization or the backing store fails.
    pub async fn put_json(&self, key: &str, value: &JsonValue, ttl_ms: u64) -> Result<(), DomainError> {
        let text = orion_codec::to_json_string(value).map_err(|e| {
            DomainError::with_owned_message(ErrorKind::Internal, "STATE_JSON_ENCODE", format!("value is not JSON-serializable: {e}"))
        })?;
        self.set_bytes(key, text.as_bytes(), ttl_ms).await
    }

    /// Fetches and parses the JSON value stored under `key`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when the backing store fails or the stored
    /// bytes are not valid JSON.
    pub async fn fetch_json(&self, key: &str) -> Result<Option<JsonValue>, DomainError> {
        let Some(bytes) = self.get_bytes(key).await? else {
            return Ok(None);
        };
        let text = String::from_utf8(bytes)
            .map_err(|_e| DomainError::new(ErrorKind::InvalidInput, "STATE_JSON_INVALID", "stored bytes are not UTF-8"))?;
        orion_codec::parse_json(&text).map(Some).map_err(|e| {
            DomainError::with_owned_message(ErrorKind::InvalidInput, "STATE_JSON_INVALID", format!("stored bytes are not valid JSON: {e}"))
        })
    }

    /// Stores `value` MessagePack-encoded under `key` for `ttl_ms`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when serialization or the backing store fails.
    pub async fn put_msgpack(&self, key: &str, value: &JsonValue, ttl_ms: u64) -> Result<(), DomainError> {
        let bytes = orion_codec::encode_msgpack(value).map_err(|e| {
            DomainError::with_owned_message(ErrorKind::Internal, "STATE_MSGPACK_ENCODE", format!("value is not MessagePack-encodable: {e}"))
        })?;
        self.set_bytes(key, &bytes, ttl_ms).await
    }

    /// Fetches and MessagePack-decodes the value stored under `key`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when the backing store fails or the stored bytes are not valid `MessagePack`.
    pub async fn fetch_msgpack(&self, key: &str) -> Result<Option<JsonValue>, DomainError> {
        let Some(bytes) = self.get_bytes(key).await? else { return Ok(None) };
        orion_codec::decode_msgpack(&bytes).map(Some).map_err(|e| {
            DomainError::with_owned_message(ErrorKind::InvalidInput, "STATE_MSGPACK_INVALID", format!("stored bytes are not valid `MessagePack`: {e}"))
        })
    }

    /// Stores `value` CBOR-encoded under `key` for `ttl_ms`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when serialization or the backing store fails.
    pub async fn put_cbor(&self, key: &str, value: &JsonValue, ttl_ms: u64) -> Result<(), DomainError> {
        let bytes = orion_codec::encode_cbor(value).map_err(|e| {
            DomainError::with_owned_message(ErrorKind::Internal, "STATE_CBOR_ENCODE", format!("value is not CBOR-encodable: {e}"))
        })?;
        self.set_bytes(key, &bytes, ttl_ms).await
    }

    /// Fetches and CBOR-decodes the value stored under `key`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when the backing store fails or the stored bytes are not valid `CBOR`.
    pub async fn fetch_cbor(&self, key: &str) -> Result<Option<JsonValue>, DomainError> {
        let Some(bytes) = self.get_bytes(key).await? else { return Ok(None) };
        orion_codec::decode_cbor(&bytes).map(Some).map_err(|e| {
            DomainError::with_owned_message(ErrorKind::InvalidInput, "STATE_CBOR_INVALID", format!("stored bytes are not valid `CBOR`: {e}"))
        })
    }

    /// Stores `value` XML-encoded under `key` for `ttl_ms`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when serialization or the backing store fails.
    pub async fn put_xml(&self, key: &str, value: &JsonValue, ttl_ms: u64) -> Result<(), DomainError> {
        let text = orion_codec::encode_xml(value).map_err(|e| {
            DomainError::with_owned_message(ErrorKind::Internal, "STATE_XML_ENCODE", format!("value is not XML-encodable: {e}"))
        })?;
        self.set_bytes(key, text.as_bytes(), ttl_ms).await
    }

    /// Fetches and XML-decodes the value stored under `key`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when the backing store fails or the stored bytes are not valid `XML`.
    pub async fn fetch_xml(&self, key: &str) -> Result<Option<JsonValue>, DomainError> {
        let Some(bytes) = self.get_bytes(key).await? else { return Ok(None) };
        orion_codec::decode_xml(&bytes).map(Some).map_err(|e| {
            DomainError::with_owned_message(ErrorKind::InvalidInput, "STATE_XML_INVALID", format!("stored bytes are not valid `XML`: {e}"))
        })
    }
}

/// Debug-friendly handle for a pluggable JSON codec.
#[derive(Clone)]
pub struct JsonCodecHandle(pub Arc<dyn orion_codec::JsonCodec>);

impl core::fmt::Debug for JsonCodecHandle {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.debug_struct("JsonCodecHandle").field("name", &self.0.name()).finish_non_exhaustive()
    }
}

impl std::ops::Deref for JsonCodecHandle {
    type Target = dyn orion_codec::JsonCodec;

    fn deref(&self) -> &Self::Target {
        &*self.0
    }
}

/// Host extensions attached to dispatch contexts: the application state
/// bag and the namespaced backing store, when configured. Erased into
/// `CallContext` so every transport path (socket, streaming, serverless,
/// mounted invokers) carries them to handlers unchanged.
#[derive(Clone, Default)]
pub struct DispatchExtensions {
    /// Application-lifetime in-process value bag.
    pub app_state: Option<Arc<AppState>>,
    /// Namespaced storage-backed state store.
    pub namespaced_state: Option<NamespacedStateStore>,
    /// Pluggable JSON codec for inbound parsing, when configured.
    pub json_codec: Option<JsonCodecHandle>,
    /// Maximum parsed `Range` elements for handler range access (`0` = default).
    pub max_ranges: usize,
    /// Default template layout applied when a view call passes none.
    pub default_layout: Option<String>,
    /// Resolved durable scope attachment from [`crate::durable_scope::DurableScopeStrategy`].
    #[cfg(feature = "resilience")] pub durable_scope: Option<Arc<crate::durable_scope::DurableScopeAttachment>>,
}

impl core::fmt::Debug for DispatchExtensions {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut debug = formatter.debug_struct("DispatchExtensions");
        debug
            .field("app_state", &self.app_state.is_some())
            .field("namespaced_state", &self.namespaced_state.is_some())
            .field("json_codec", &self.json_codec.as_ref().map(|codec| codec.name()))
            .field("max_ranges", &self.max_ranges)
            .field("default_layout", &self.default_layout.is_some());
        #[cfg(feature = "resilience")]
        debug.field("durable_scope", &self.durable_scope.is_some());
        debug.finish_non_exhaustive()
    }
}

/// Attaches `extensions` and a request deadline derived from
/// `request_timeout_ms` (0 = leave unset) to `ctx`. The deadline is
/// cooperative information for handlers; enforcement stays with the
/// transport timeouts. Attaching empty extensions leaves any extension
/// already present on `ctx` untouched.
pub(crate) fn attach_dispatch_extensions(
    mut ctx: orion_contracts::CallContext,
    extensions: DispatchExtensions,
    request_timeout_ms: u64,
) -> orion_contracts::CallContext {
    if let Some(erased) = extensions.erased() {
        ctx = ctx.with_extension_state(erased);
    }
    if request_timeout_ms > 0 {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX));
        ctx = ctx.with_deadline_at_ms(now_ms.saturating_add(request_timeout_ms));
    }
    ctx
}

impl DispatchExtensions {
    /// Returns `true` when neither extension is installed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        let base = self.app_state.is_none() && self.namespaced_state.is_none() && self.json_codec.is_none();
        #[cfg(feature = "resilience")]
        let base = base && self.durable_scope.is_none();
        base
    }

    /// Wraps these extensions for attachment to a call context (erased at
    /// the `with_extension_state` call site by unsized coercion).
    #[must_use]
    pub fn erased(self) -> Option<Arc<Self>> {
        (!self.is_empty()).then(|| Arc::new(self))
    }
}

#[cfg(test)]
mod tests {
    use super::{AppState, NamespacedStateStore};
    use orion_codec::JsonValue;
    use std::sync::Arc;

    #[test]
    fn app_state_roundtrips_typed_values() {
        let state = AppState::new();
        assert!(state.is_empty());
        state.set("name", String::from("orion"));
        state.set("answer", 42_u32);
        assert!(state.has("name"));
        assert_eq!(state.get::<String>("name").as_deref(), Some("orion"));
        assert_eq!(state.expect_value::<u32>("answer"), 42);
        assert_eq!(state.get::<u32>("name"), None, "wrong type reads as absent");
        assert_eq!(state.keys(), vec![String::from("answer"), String::from("name")]);
        assert!(state.delete("name"));
        assert!(!state.delete("name"));
        state.reset();
        assert!(state.is_empty());
    }

    #[tokio::test]
    async fn namespaced_state_store_roundtrips_bytes_and_json() {
        let backing = Arc::new(orion_runtime::InMemoryCacheStore::new());
        let shared = NamespacedStateStore::new(backing, "app");
        shared.set_bytes("raw", b"payload", 60_000).await.expect("set");
        assert_eq!(shared.get_bytes("raw").await.expect("get").as_deref(), Some(b"payload".as_slice()));
        assert!(shared.has("raw").await.expect("has"));
        shared
            .put_json("doc", &JsonValue::String(String::from("hello")), 60_000)
            .await
            .expect("set json");
        assert_eq!(
            shared.fetch_json("doc").await.expect("get json"),
            Some(JsonValue::String(String::from("hello")))
        );
        assert_eq!(shared.reset().await.expect("reset"), 2, "both namespaced keys removed");
        assert!(!shared.has("raw").await.expect("has after reset"));
    }
}
