//! Sharded cluster cache over multiple [`CacheStore`] shards (feature `cache`).

use std::sync::Arc;

use orion_contracts::{BoxFuture, CacheStore, DomainError, ErrorKind};
use orion_resilience::ConsistentHash;

/// [`CacheStore`] sharding keys across independent shards by consistent hashing.
pub struct ClusterCacheStore {
    shards: Vec<Arc<dyn CacheStore>>,
    ring: ConsistentHash,
}

impl core::fmt::Debug for ClusterCacheStore {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ClusterCacheStore")
            .field("shards", &self.shards.len())
            .finish_non_exhaustive()
    }
}

impl ClusterCacheStore {
    /// Builds a cluster over `shards` with `replicas` ring points per shard.
    #[must_use]
    pub fn new(shards: Vec<Arc<dyn CacheStore>>, replicas: usize) -> Self {
        let mut ring = ConsistentHash::new(replicas);
        for i in 0..shards.len() {
            ring.add(format!("shard-{i}"), 1);
        }
        Self { shards, ring }
    }

    /// Returns how many shards the cluster holds.
    #[must_use]
    pub fn shard_count(&self) -> usize {
        self.shards.len()
    }

    fn shard_for(&self, key: &str) -> Option<Arc<dyn CacheStore>> {
        let name = self.ring.get(key)?;
        let idx: usize = name.strip_prefix("shard-")?.parse().ok()?;
        self.shards.get(idx).cloned()
    }

    fn empty_error() -> DomainError {
        DomainError::new(ErrorKind::Unavailable, "CLUSTER_CACHE_EMPTY", "cluster cache has no shards")
    }
}

impl CacheStore for ClusterCacheStore {
    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, DomainError>> {
        Box::pin(async move {
            match self.shard_for(key) {
                Some(shard) => shard.get(key).await,
                None => Ok(None),
            }
        })
    }

    fn set<'a>(
        &'a self,
        key: &'a str,
        value: &'a [u8],
        ttl_ms: u64,
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async move {
            match self.shard_for(key) {
                Some(shard) => shard.set(key, value, ttl_ms).await,
                None => Err(Self::empty_error()),
            }
        })
    }

    fn remove_by_prefix<'a>(
        &'a self,
        prefix: &'a str,
    ) -> BoxFuture<'a, Result<u64, DomainError>> {
        Box::pin(async move {
            let mut removed = 0_u64;
            for shard in &self.shards {
                removed = removed.saturating_add(shard.remove_by_prefix(prefix).await?);
            }
            Ok(removed)
        })
    }

    fn get_many<'a>(
        &'a self,
        keys: &'a [&'a str],
    ) -> BoxFuture<'a, Result<Vec<Option<Vec<u8>>>, DomainError>> {
        Box::pin(async move {
            let mut results = Vec::with_capacity(keys.len());
            for key in keys {
                results.push(self.get(key).await?);
            }
            Ok(results)
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use orion_contracts::CacheStore;

    use super::ClusterCacheStore;
    use crate::cache::InMemoryCacheStore;

    #[tokio::test]
    async fn cluster_routes_keys_to_stable_shards() {
        let stores: Vec<Arc<InMemoryCacheStore>> =
            (0..3).map(|_| Arc::new(InMemoryCacheStore::new())).collect();
        let shards: Vec<Arc<dyn CacheStore>> = stores
            .iter()
            .map(|store| -> Arc<dyn CacheStore> { Arc::<InMemoryCacheStore>::clone(store) })
            .collect();
        let cluster = ClusterCacheStore::new(shards, 50);
        assert_eq!(cluster.shard_count(), 3);
        cluster.set("user-42", b"payload", 60_000).await.expect("set");
        assert_eq!(
            cluster.get("user-42").await.expect("get"),
            Some(b"payload".to_vec()),
            "same key resolves to the same shard"
        );
        assert_eq!(cluster.get("missing").await.expect("miss"), None);

        // Distribution: many keys must land on more than one physical shard.
        for index in 0..90_u32 {
            cluster
                .set(&format!("bulk-{index}"), b"v", 60_000)
                .await
                .expect("bulk set");
        }
        let mut non_empty_shards = 0_usize;
        let mut total_hits = 0_usize;
        for store in &stores {
            let mut hits = 0_usize;
            for index in 0..90_u32 {
                if store.get_sync(&format!("bulk-{index}")).expect("shard get").is_some() {
                    hits += 1;
                }
            }
            total_hits += hits;
            if hits > 0 {
                non_empty_shards += 1;
            }
        }
        assert_eq!(total_hits, 90, "every key stored exactly once across shards");
        assert!(non_empty_shards > 1, "keys spread over multiple shards, not pinned to one");

        let removed = cluster.remove_by_prefix("user-").await.expect("prefix delete");
        assert_eq!(removed, 1);
        assert_eq!(cluster.get("user-42").await.expect("gone"), None);
    }
}
