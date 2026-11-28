//! Cross-platform `AssetStore` preventing Windows/Unix path traversal.

use std::collections::BTreeMap;

use crate::error::RestError;
use crate::extract::sanitize_asset_key;

/// Abstract asset storage port verified by contractual tests.
pub trait AssetStore: Send + Sync {
    /// Stores `bytes` at validated relative `key`.
    ///
    /// # Errors
    ///
    /// Returns [`RestError::BadRequest`] if `key` contains path traversal or invalid characters.
    fn put(&mut self, key: &str, bytes: Vec<u8>) -> Result<(), RestError>;

    /// Retrieves asset bytes for validated relative `key`.
    ///
    /// # Errors
    ///
    /// Returns [`RestError::BadRequest`] on traversal or [`RestError::NotFound`] if absent.
    fn get(&self, key: &str) -> Result<&[u8], RestError>;
}

/// In-memory deterministic [`AssetStore`] rejecting Windows/Unix traversal and drive prefixes.
#[derive(Debug, Clone, Default)]
pub struct InMemoryAssetStore {
    files: BTreeMap<String, Vec<u8>>,
}

impl InMemoryAssetStore {
    /// Creates an empty [`InMemoryAssetStore`].
    pub fn new() -> Self {
        Self::default()
    }
}

impl AssetStore for InMemoryAssetStore {
    fn put(&mut self, key: &str, bytes: Vec<u8>) -> Result<(), RestError> {
        let clean = validate_platform_asset_key(key)?;
        self.files.insert(clean, bytes);
        Ok(())
    }

    fn get(&self, key: &str) -> Result<&[u8], RestError> {
        let clean = validate_platform_asset_key(key)?;
        self.files
            .get(&clean)
            .map(Vec::as_slice)
            .ok_or(RestError::NotFound)
    }
}

fn validate_platform_asset_key(raw: &str) -> Result<String, RestError> {
    if raw.contains(':') || raw.starts_with('/') {
        return Err(RestError::BadRequest("invalid asset key"));
    }
    sanitize_asset_key(raw).ok_or(RestError::BadRequest("path traversal rejected"))
}
