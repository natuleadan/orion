//! Inbound webhook HMAC verification with secret rotation and delivery deduplication.
//!
//! Webhooks carry `secret`/`prev_secret` rotation (`grace_until` semantics live with the
//! caller, which selects which secret is active) and a `webhook-id` deduplication cache
//! so redelivered events are acknowledged without re-execution. A clocked cache entry
//! also bounds redelivery to a symmetric five-minute window around the first sighting.

use alloc::collections::VecDeque;
use alloc::string::String;

use orion_contracts::MonotonicClockPort;
use orion_crypto::{ct_eq, hmac_sha256};

use crate::error::SecurityError;

/// Maximum absolute skew accepted for a webhook redelivery, in milliseconds.
pub const WEBHOOK_REPLAY_WINDOW_MS: u64 = 300_000;

/// Verifies an inbound webhook payload against `secret`, falling back to `prev_secret`.
///
/// The expected tag is `HMAC-SHA256(secret, payload)` compared in constant time.
///
/// # Errors
///
/// Returns [`SecurityError::InvalidWebhookSignature`] when `tag` matches neither secret.
pub fn verify_webhook_signature(
    secret: &[u8],
    prev_secret: Option<&[u8]>,
    payload: &[u8],
    tag: &[u8; 32],
) -> Result<(), SecurityError> {
    let expected = hmac_sha256(secret, payload);
    if ct_eq(&expected, tag) {
        return Ok(());
    }
    if let Some(prev) = prev_secret {
        let prev_expected = hmac_sha256(prev, payload);
        if ct_eq(&prev_expected, tag) {
            return Ok(());
        }
    }
    Err(SecurityError::InvalidWebhookSignature)
}

/// A recorded delivery and the clock value at which it was first seen.
#[derive(Debug, Clone)]
struct Delivery {
    id: String,
    inserted_ms: u64,
}

/// Bounded `webhook-id` deduplication cache.
///
/// Remembers the last `capacity` delivery IDs with their insertion time. `check_and_insert`
/// reports `true` when the ID was already seen (redelivery) and records unseen IDs,
/// evicting the oldest first. The clocked variant also rejects redeliveries outside the
/// [`WEBHOOK_REPLAY_WINDOW_MS`] window around the insertion time.
#[derive(Debug, Clone, Default)]
pub struct WebhookIdCache {
    capacity: usize,
    replay_window_ms: u64,
    ids: VecDeque<Delivery>,
}

impl WebhookIdCache {
    /// Creates a cache remembering up to `capacity` delivery IDs (minimum 1).
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            replay_window_ms: WEBHOOK_REPLAY_WINDOW_MS,
            ids: VecDeque::new(),
        }
    }

    /// Sets the redelivery freshness window in milliseconds.
    #[must_use]
    pub fn with_replay_window_ms(mut self, window_ms: u64) -> Self {
        self.replay_window_ms = window_ms;
        self
    }

    /// Returns `true` for a repeated `webhook-id`; otherwise records it.
    ///
    /// This entry point has no clock, so it cannot enforce redelivery freshness;
    /// new IDs receive a zero timestamp. Prefer [`Self::check_and_insert_with_clock`]
    /// when replay freshness must be checked.
    pub fn check_and_insert(&mut self, webhook_id: &str) -> bool {
        if self.ids.iter().any(|entry| entry.id.as_str() == webhook_id) {
            return true;
        }
        self.insert(webhook_id, 0);
        false
    }

    /// Records a delivery and reports whether it is a clocked redelivery.
    ///
    /// A first sighting returns `Ok(false)` and stores `clock`'s current time. A repeat
    /// within [`WEBHOOK_REPLAY_WINDOW_MS`] of that insertion time returns `Ok(true)`;
    /// the insertion time is not refreshed, so an attacker cannot slide the window.
    ///
    /// # Errors
    ///
    /// Returns [`SecurityError::InvalidWebhookSignature`] when a known ID is presented
    /// later or earlier than [`WEBHOOK_REPLAY_WINDOW_MS`] from its insertion time.
    pub fn check_and_insert_with_clock(
        &mut self,
        webhook_id: &str,
        clock: &dyn MonotonicClockPort,
    ) -> Result<bool, SecurityError> {
        let now_ms = clock.now_ms();
        if let Some(entry) = self.ids.iter().find(|entry| entry.id.as_str() == webhook_id) {
            return if entry.inserted_ms.abs_diff(now_ms) <= self.replay_window_ms {
                Ok(true)
            } else {
                Err(SecurityError::InvalidWebhookSignature)
            };
        }
        self.insert(webhook_id, now_ms);
        Ok(false)
    }

    fn insert(&mut self, webhook_id: &str, inserted_ms: u64) {
        if self.ids.len() >= self.capacity {
            self.ids.pop_front();
        }
        self.ids.push_back(Delivery {
            id: String::from(webhook_id),
            inserted_ms,
        });
    }

 /// Returns the number of IDs currently remembered.
    pub fn len(&self) -> usize {
        self.ids.len()
    }

 /// Returns `true` when no delivery ID is remembered.
    pub fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }
}

/// Fuzz-target entry helper for `fuzz_webhook_verify`.
pub fn fuzz_parse_webhook(data: &[u8]) {
    if data.len() < 64 {
        return;
    }
    let mut tag = [0_u8; 32];
    tag.copy_from_slice(&data[..32]);
    let _ = verify_webhook_signature(&data[32..48], None, &data[48..], &tag);
    let mut cache = WebhookIdCache::new(8);
    if let Ok(id) = core::str::from_utf8(&data[48..56]) {
        let _ = cache.check_and_insert(id);
    }
}
