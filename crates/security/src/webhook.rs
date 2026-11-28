//! Inbound webhook HMAC verification with secret rotation and delivery deduplication.
//!
//! Webhooks carry `secret`/`prev_secret` rotation (`grace_until` semantics live with the
//! caller, which selects which secret is active) and a `webhook-id` deduplication cache
//! so redelivered events are acknowledged without re-execution.

use alloc::collections::VecDeque;
use alloc::string::String;

use orion_crypto::{ct_eq, hmac_sha256};

use crate::error::SecurityError;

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

/// Bounded `webhook-id` deduplication cache.
///
/// Remembers the last `capacity` delivery IDs; `check_and_insert` reports `true` when the
/// ID was already seen (redelivery) and records unseen IDs, evicting the oldest first.
#[derive(Debug, Clone, Default)]
pub struct WebhookIdCache {
    capacity: usize,
    ids: VecDeque<String>,
}

impl WebhookIdCache {
    /// Creates a cache remembering up to `capacity` delivery IDs (minimum 1).
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            ids: VecDeque::new(),
        }
    }

    /// Returns `true` for a repeated `webhook-id`; otherwise records it.
    pub fn check_and_insert(&mut self, webhook_id: &str) -> bool {
        if self.ids.iter().any(|id| id.as_str() == webhook_id) {
            return true;
        }
        if self.ids.len() >= self.capacity {
            self.ids.pop_front();
        }
        self.ids.push_back(String::from(webhook_id));
        false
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
