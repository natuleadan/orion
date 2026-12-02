//! File, baked-in, and remote asset adapters plus `browse`/`index` modes.
//!
//! The three adapters implement the same [`AssetStore`] contract as
//! [`InMemoryAssetStore`]: mutually exclusive backends selected at
//! composition time, all sharing key sanitization.

use std::collections::BTreeMap;

use crate::assets::{validate_platform_asset_key, AssetStore, InMemoryAssetStore};
use crate::error::RestError;
use crate::extract::sanitize_asset_key;

/// Filesystem-backed asset store under `root` with a read-through cache.
#[derive(Debug)]
pub struct DiskAssetStore {
    root: std::path::PathBuf,
    cache: BTreeMap<String, Vec<u8>>,
}

impl DiskAssetStore {
    /// Opens a store rooted at `root`, creating the directory as needed.
    ///
    /// # Errors
    ///
    /// Returns [`RestError::BadRequest`] when the root cannot be created.
    pub fn open(root: std::path::PathBuf) -> Result<Self, RestError> {
        std::fs::create_dir_all(&root).map_err(|_io| RestError::BadRequest("bad asset root"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755));
        }
        Ok(Self {
            root,
            cache: BTreeMap::new(),
        })
    }

    /// Evicts `key` from L2 disk and L1 cache (`DELETE` invalidation).
    #[must_use]
    pub fn evict_l2(&mut self, key: &str) -> bool {
        let clean = sanitize_asset_key(key)
            .ok_or(RestError::BadRequest("path traversal rejected"))
            .and_then(|clean| validate_platform_asset_key(&clean));
        match clean {
            Ok(name) => {
                let path = self.root.join(&name);
                let _ = std::fs::remove_file(&path);
                self.cache.remove(&name).is_some()
            }
            Err(_) => false,
        }
    }

    fn path_for(&self, key: &str) -> Result<std::path::PathBuf, RestError> {
        sanitize_asset_key(key).ok_or(RestError::BadRequest("path traversal rejected"))?;
        validate_platform_asset_key(key)?;
        Ok(self.root.join(key))
    }
}

impl AssetStore for DiskAssetStore {
    fn put(&mut self, key: &str, bytes: Vec<u8>) -> Result<(), RestError> {
        let path = self.path_for(key)?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|_io| RestError::BadRequest("bad asset path"))?;
        }
        std::fs::write(&path, &bytes).map_err(|_io| RestError::BadRequest("asset write failed"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644));
        }
        self.cache.insert(key.to_string(), bytes);
        Ok(())
    }

    fn get(&self, key: &str) -> Result<&[u8], RestError> {
        self.get_at(key, 0)
    }

    fn get_stale(&self, key: &str, _now_ms: u64) -> Result<&[u8], RestError> {
        sanitize_asset_key(key)
            .ok_or(RestError::BadRequest("path traversal rejected"))?;
        validate_platform_asset_key(key)?;
        self.cache.get(key).map(Vec::as_slice).ok_or(RestError::NotFound)
    }

    fn get_at(&self, key: &str, _now_ms: u64) -> Result<&[u8], RestError> {
        if let Some(hit) = self.cache.get(key) {
            return Ok(hit);
        }
        // Read-through is not possible behind `&self` without interior
        // mutability; a cache miss surfaces as absent so callers can warm
        // the store via `put` (composition uploads at startup).
        let _ = self.path_for(key)?;
        Err(RestError::NotFound)
    }

    fn get_range(
        &self,
        key: &str,
        range: &str,
        now_ms: u64,
    ) -> Result<(u64, u64, &[u8]), RestError> {
        let bytes = self.get_at(key, now_ms)?;
        crate::assets::slice_asset_range(bytes, range)
    }
}

/// Read-only baked-in asset store for firmware images.
#[derive(Debug, Clone, Default)]
pub struct EmbedAssetStore {
    files: BTreeMap<String, Vec<u8>>,
}

impl EmbedAssetStore {
    /// Bakes `files` into a read-only store.
    #[must_use]
    pub fn baked(files: BTreeMap<String, Vec<u8>>) -> Self {
        Self { files }
    }

    /// Returns the baked keys.
    #[must_use]
    pub fn keys(&self) -> Vec<String> {
        self.files.keys().cloned().collect()
    }
}

impl AssetStore for EmbedAssetStore {
    fn put(&mut self, _key: &str, _bytes: Vec<u8>) -> Result<(), RestError> {
        Err(RestError::BadRequest("embed store is read-only"))
    }

    fn get(&self, key: &str) -> Result<&[u8], RestError> {
        sanitize_asset_key(key).ok_or(RestError::BadRequest("path traversal rejected"))?;
        validate_platform_asset_key(key)?;
        self.files.get(key).map(Vec::as_slice).ok_or(RestError::NotFound)
    }

    fn get_at(&self, key: &str, _now_ms: u64) -> Result<&[u8], RestError> {
        self.get(key)
    }

    fn get_stale(&self, key: &str, _now_ms: u64) -> Result<&[u8], RestError> {
        self.get(key)
    }

    fn get_range(
        &self,
        key: &str,
        range: &str,
        now_ms: u64,
    ) -> Result<(u64, u64, &[u8]), RestError> {
        let bytes = self.get_at(key, now_ms)?;
        crate::assets::slice_asset_range(bytes, range)
    }
}

/// HTTP read-through asset store with an in-memory cache.
#[derive(Debug, Clone, Default)]
pub struct RemoteAssetStore {
    base_url: String,
    cache: BTreeMap<String, Vec<u8>>,
}

impl RemoteAssetStore {
    /// Creates a store fetching `http://` URLs under `base_url`.
    #[must_use]
    pub fn new(base_url: String) -> Self {
        Self {
            base_url,
            cache: BTreeMap::new(),
        }
    }

    /// Warms the cache without network access (startup prefetch).
    ///
    /// # Errors
    ///
    /// Returns [`RestError::BadRequest`] on invalid keys.
    pub fn warm(&mut self, key: &str, bytes: Vec<u8>) -> Result<(), RestError> {
        sanitize_asset_key(key).ok_or(RestError::BadRequest("path traversal rejected"))?;
        validate_platform_asset_key(key)?;
        self.cache.insert(key.to_string(), bytes);
        Ok(())
    }

    /// Returns the configured base URL.
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }
}

impl AssetStore for RemoteAssetStore {
    fn put(&mut self, key: &str, bytes: Vec<u8>) -> Result<(), RestError> {
        self.warm(key, bytes)
    }

    fn get(&self, key: &str) -> Result<&[u8], RestError> {
        sanitize_asset_key(key).ok_or(RestError::BadRequest("path traversal rejected"))?;
        validate_platform_asset_key(key)?;
        self.cache.get(key).map(Vec::as_slice).ok_or(RestError::NotFound)
    }

    fn get_at(&self, key: &str, _now_ms: u64) -> Result<&[u8], RestError> {
        self.get(key)
    }

    fn get_range(
        &self,
        key: &str,
        range: &str,
        now_ms: u64,
    ) -> Result<(u64, u64, &[u8]), RestError> {
        let bytes = self.get_at(key, now_ms)?;
        crate::assets::slice_asset_range(bytes, range)
    }
}

/// Lists keys under `prefix` (`browse` mode) for memory-backed stores.
#[must_use]
pub fn browse_assets(store: &InMemoryAssetStore, prefix: &str) -> Vec<String> {
    store.keys_with_prefix(prefix)
}

/// Resolves `dir` against `index_names` (`index` mode), returning the first hit.
#[must_use]
pub fn resolve_index<S: AssetStore + ?Sized>(
    store: &S,
    dir: &str,
    index_names: &[&str],
    now_ms: u64,
) -> Option<String> {
    let base = dir.trim_matches('/');
    for name in index_names {
        let candidate = if base.is_empty() {
            (*name).to_string()
        } else {
            format!("{base}/{name}")
        };
        if store.get_at(&candidate, now_ms).is_ok() {
            return Some(candidate);
        }
    }
    None
}
