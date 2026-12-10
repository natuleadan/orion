//! Typed key/value wrapper over a [`CacheStore`].

use std::sync::Arc;

use orion_contracts::{CacheStore, DomainError};

use crate::typed_bus::{EventCodec, invalid};

/// Typed key/value wrapper over a [`CacheStore`].
///
/// Key-craft contract: the stored key is `prefix:key`, so neither
/// the prefix nor keys may contain `:` (otherwise wrappers can
/// alias each other's entries and `clear_prefix` over-deletes).
/// The 1 MiB cap applies on write only; reads decode whatever
/// bytes sit under the prefix. A decode-poison entry fails every
/// `get` until its TTL expires or `clear_prefix` runs (the port
/// has no single-key delete to drop it sooner).
pub struct TypedKv<T> {
    store: Arc<dyn CacheStore>,
    prefix: String,
    codec: Arc<dyn EventCodec<T>>,
}

impl<T> TypedKv<T> {
    /// Creates a typed view under `prefix` (keys are `prefix:key`).
    #[must_use]
    pub fn new(store: Arc<dyn CacheStore>, prefix: impl Into<String>, codec: Arc<dyn EventCodec<T>>) -> Self {
        Self { store, prefix: prefix.into(), codec }
    }

    fn full_key(&self, key: &str) -> String {
        format!("{}:{}", self.prefix, key)
    }

    /// Fetches and decodes `key`; `None` on a miss.
    ///
    /// # Errors
    ///
    /// Returns the store error, or the codec decode error.
    pub async fn get(&self, key: &str) -> Result<Option<T>, DomainError> {
        match self.store.get(&self.full_key(key)).await? {
            Some(bytes) => Ok(Some(self.codec.decode(&bytes)?)),
            None => Ok(None),
        }
    }

    /// Encodes and stores `value` under `key` with a TTL.
    ///
    /// # Errors
    ///
    /// Returns the codec encode error or the store error.
    pub async fn set(&self, key: &str, value: &T, ttl_ms: u64) -> Result<(), DomainError> {
        let bytes = self.codec.encode(value)?;
        if bytes.len() > 1_048_576 {
            return Err(invalid("TYPED_KV_TOO_LARGE", "encoded value exceeds the size budget"));
        }
        self.store.set(&self.full_key(key), &bytes, ttl_ms).await
    }

    /// Deletes every entry under this wrapper's prefix.
    ///
    /// # Errors
    ///
    /// Returns the store error.
    pub async fn clear_prefix(&self) -> Result<u64, DomainError> {
        self.store.remove_by_prefix(&format!("{}:", self.prefix)).await
    }
}

impl<T> std::fmt::Debug for TypedKv<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TypedKv").field("prefix", &self.prefix).finish_non_exhaustive()
    }
}
