//! Bridge from the portable asset port to the operational in-memory store.

use std::sync::{Arc, Mutex};

use orion_contracts::{AssetStore as AssetPort, BoxFuture, DomainError, ErrorKind};

use crate::assets::{AssetStore as _, InMemoryAssetStore};
use crate::error::RestError;

/// Adapter exposing an [`InMemoryAssetStore`] through the portable asset port.
///
/// # Examples
///
/// ```
/// use orion_transport_rest::contracts_bridge::PortAssetStore;
///
/// let port = PortAssetStore::new();
/// assert!(format!("{port:?}").contains("PortAssetStore"));
/// ```
#[derive(Debug, Clone)]
pub struct PortAssetStore {
    inner: Arc<Mutex<InMemoryAssetStore>>,
}

impl PortAssetStore {
    /// Creates an empty adapter.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_transport_rest::contracts_bridge::PortAssetStore;
    ///
    /// let port = PortAssetStore::new();
    /// assert!(format!("{port:?}").contains("PortAssetStore"));
    /// ```
    pub fn new() -> Self {
        Self::from_store(InMemoryAssetStore::new())
    }

    /// Wraps an existing operational store.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_transport_rest::{InMemoryAssetStore, contracts_bridge::PortAssetStore};
    ///
    /// let port = PortAssetStore::from_store(InMemoryAssetStore::with_capacity(4));
    /// assert!(format!("{port:?}").contains("PortAssetStore"));
    /// ```
    pub fn from_store(store: InMemoryAssetStore) -> Self {
        Self {
            inner: Arc::new(Mutex::new(store)),
        }
    }
}

impl Default for PortAssetStore {
    fn default() -> Self {
        Self::new()
    }
}

impl AssetPort for PortAssetStore {
    fn get_asset<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, DomainError>> {
        let key = String::from(key);
        Box::pin(async move {
            let store = self.inner.lock().map_err(|_err| {
                DomainError::new(ErrorKind::Unavailable, "ASSET_LOCK", "asset lock poisoned")
            })?;
            match store.get(&key) {
                Ok(bytes) => Ok(Some(bytes.to_vec())),
                Err(RestError::NotFound) => Ok(None),
                Err(RestError::BadRequest(_)) => Err(DomainError::new(
                    ErrorKind::InvalidInput,
                    "ASSET_KEY",
                    "invalid asset key",
                )),
                Err(_error) => Err(DomainError::new(
                    ErrorKind::Unavailable,
                    "ASSET_READ",
                    "asset read failed",
                )),
            }
        })
    }
}
