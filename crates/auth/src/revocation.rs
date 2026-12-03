//! Token revocation list with single-use consumption and bounded memory.
//!
//! Revocations carry the token expiry so dead entries prune themselves; when
//! the list is full the entry closest to expiry yields, keeping the newest
//! revocation recorded.

use alloc::collections::BTreeMap;
use alloc::string::String;

use crate::error::AccessFailure;

/// Revocation backend consumed by routers and single-use flows.
pub trait TokenRevocationPort: Send + Sync {
    /// Records `token_id` until `expires_at_ms`; evicts to stay bounded.
    fn revoke(&mut self, token_id: &str, expires_at_ms: u64, now_ms: u64);
    /// Returns `true` while a live revocation covers `token_id`.
    fn is_revoked(&self, token_id: &str, now_ms: u64) -> bool;
    /// Consumes a single-use token: first presentation succeeds, replays fail.
    ///
    /// The first presentation registers the token as consumed; an explicitly
    /// revoked (unconsumed) token stays rejected. Expiry is checked before
    /// consumption state, so a post-expiry replay reports [`AccessFailure::TokenExpired`]
    /// (the router rejects expired tokens before reaching the store anyway).
    ///
    /// # Errors
    ///
    /// Returns [`AccessFailure::ReplayDetected`] on reuse, [`AccessFailure::Unauthorized`]
    /// for a revoked token, [`AccessFailure::TokenExpired`] past expiry.
    fn consume_single_use(
        &mut self,
        token_id: &str,
        expires_at_ms: u64,
        now_ms: u64,
    ) -> Result<(), AccessFailure>;
    /// Drops expired entries, returning the survivor count.
    fn prune(&mut self, now_ms: u64) -> usize;
}

#[derive(Debug, Clone)]
struct RevocationEntry {
    expires_at_ms: u64,
    consumed: bool,
}

/// In-memory [`TokenRevocationPort`] with an entry cap (`0` = unbounded).
#[derive(Debug, Default, Clone)]
pub struct InMemoryRevocationList {
    entries: BTreeMap<String, RevocationEntry>,
    max_entries: usize,
}

impl InMemoryRevocationList {
    /// Creates an empty list capped at `max_entries` (`0` = unbounded).
    pub fn new(max_entries: usize) -> Self {
        Self {
            entries: BTreeMap::new(),
            max_entries,
        }
    }
    /// Returns the live entry count including consumed-but-unexpired tokens.
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    /// Returns `true` when no revocation is stored.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    fn evict_nearest_expiry(&mut self) {
        let mut oldest: Option<(String, u64)> = None;
        for (id, entry) in &self.entries {
            let replace = oldest.as_ref().is_none_or(|(_, exp)| entry.expires_at_ms < *exp);
            if replace {
                oldest = Some((id.clone(), entry.expires_at_ms));
            }
        }
        if let Some((id, _)) = oldest {
            self.entries.remove(&id);
        }
    }
}

impl TokenRevocationPort for InMemoryRevocationList {
    fn revoke(&mut self, token_id: &str, expires_at_ms: u64, now_ms: u64) {
        self.prune(now_ms);
        if self.max_entries > 0 {
            while self.entries.len() >= self.max_entries {
                let before = self.entries.len();
                self.evict_nearest_expiry();
                if self.entries.len() == before {
                    break;
                }
            }
        }
        self.entries.insert(
            String::from(token_id),
            RevocationEntry {
                expires_at_ms,
                consumed: false,
            },
        );
    }
    fn is_revoked(&self, token_id: &str, now_ms: u64) -> bool {
        self.entries
            .get(token_id)
            .is_some_and(|entry| now_ms < entry.expires_at_ms)
    }
    fn consume_single_use(
        &mut self,
        token_id: &str,
        expires_at_ms: u64,
        now_ms: u64,
    ) -> Result<(), AccessFailure> {
        match self.entries.get_mut(token_id) {
            Some(entry) if now_ms >= entry.expires_at_ms => Err(AccessFailure::TokenExpired),
            Some(entry) if entry.consumed => Err(AccessFailure::ReplayDetected),
            Some(_) => Err(AccessFailure::Unauthorized),
            None => {
                if self.max_entries > 0 && self.entries.len() >= self.max_entries {
                    self.evict_nearest_expiry();
                }
                self.entries.insert(
                    String::from(token_id),
                    RevocationEntry {
                        expires_at_ms,
                        consumed: true,
                    },
                );
                Ok(())
            }
        }
    }
    fn prune(&mut self, now_ms: u64) -> usize {
        self.entries.retain(|_, entry| now_ms < entry.expires_at_ms);
        self.entries.len()
    }
}
