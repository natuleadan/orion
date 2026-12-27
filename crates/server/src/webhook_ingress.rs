//! Inbound webhook verification with an explicit, deterministic freshness window.

use orion_contracts::{DomainError, ErrorKind};
use orion_security::{WebhookIdCache, verify_webhook_signature};

#[expect(clippy::as_conversions, reason = "security const is 300_000, far below i64::MAX")]
#[expect(clippy::cast_possible_wrap, reason = "security const is 300_000, far below i64::MAX")]
const FRESHNESS_WINDOW_MS: i64 = orion_security::WEBHOOK_REPLAY_WINDOW_MS as i64;

/// Exactly the raw bytes covered by the accepted HMAC tag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedWebhook {
    /// Raw payload bytes, unmodified before verification.
    pub bytes: Vec<u8>,
    /// Delivery identifier recorded by the deduplication cache.
    pub delivery_id: String,
}

/// Verifies tag, freshness and delivery deduplication for an inbound webhook.
///
/// Both freshness bounds are independent, so a one-sided widening is observable.
/// `now_ms` and `event_ts_ms` are supplied by the caller: no wall clock is read.
///
/// # Errors
///
/// Returns [`DomainError`] when the timestamp is stale, the tag mismatches, the
/// delivery ID replays, or the arithmetic bounds overflow.
///
/// # Examples
///
/// ```
/// use orion_crypto::hmac_sha256;
/// use orion_server::webhook_ingress::verify_ingress;
/// use orion_security::WebhookIdCache;
///
/// let raw = br#"{ "b":1, "a":2 }"#;
/// let tag = hmac_sha256(b"secret", raw);
/// let mut cache = WebhookIdCache::new(8);
/// assert!(verify_ingress(raw, 0, 0, &tag, b"secret", None, "delivery-1", &mut cache).is_ok());
/// ```
/// Verifies an inbound webhook at the HTTP boundary: sanitizes headers first,
///
/// then checks tag, freshness and delivery deduplication.
///
/// # Errors
///
/// Returns [`DomainError`] when headers are unsafe or [`verify_ingress`] rejects.
///
/// # Examples
///
/// ```
/// use orion_crypto::hmac_sha256;
/// use orion_server::webhook_ingress::verify_webhook_http;
/// use orion_security::{ProxyTrust, WebhookIdCache};
///
/// let raw = br#"{ "b":1 }"#;
/// let tag = hmac_sha256(b"secret", raw);
/// let mut headers = vec![(String::from("Host"), String::from("example.test"))];
/// let mut cache = WebhookIdCache::new(8);
/// let out = verify_webhook_http(&mut headers, raw, 0, 0, &tag, b"secret", None, "d-1", &mut cache, ProxyTrust::Untrusted).expect("verified");
/// assert_eq!(out.bytes, raw);
/// let mut evil = vec![(String::from("X-Evil"), String::from("a\r\nb"))];
/// let mut cache = WebhookIdCache::new(8);
/// assert!(verify_webhook_http(&mut evil, raw, 0, 0, &tag, b"secret", None, "d-2", &mut cache, ProxyTrust::Untrusted).is_err());
/// ```
#[expect(clippy::too_many_arguments, reason = "explicit ingress inputs stay auditable")]
pub fn verify_webhook_http(
    headers: &mut Vec<(String, String)>,
    raw: &[u8],
    event_ts_ms: i64,
    now_ms: i64,
    tag: &[u8; 32],
    secret: &[u8],
    previous_secret: Option<&[u8]>,
    delivery_id: &str,
    cache: &mut WebhookIdCache,
    trust: orion_security::ProxyTrust,
) -> Result<VerifiedWebhook, DomainError> {
    crate::header_sanitize::sanitize_inbound_headers(headers, trust)?;
    verify_ingress(raw, event_ts_ms, now_ms, tag, secret, previous_secret, delivery_id, cache)
}

/// Verifies tag, freshness and delivery deduplication for an inbound webhook.
///
/// Both freshness bounds are independent, so a one-sided widening is observable.
/// `now_ms` and `event_ts_ms` are supplied by the caller: no wall clock is read.
///
/// # Errors
///
/// Returns [`DomainError`] when the timestamp is stale, the tag mismatches, the
/// delivery ID replays, or the arithmetic bounds overflow.
///
/// # Examples
///
/// ```
/// use orion_crypto::hmac_sha256;
/// use orion_server::webhook_ingress::verify_ingress;
/// use orion_security::WebhookIdCache;
///
/// let raw = br#"{ "b":1, "a":2 }"#;
/// let tag = hmac_sha256(b"secret", raw);
/// let mut cache = WebhookIdCache::new(8);
/// assert!(verify_ingress(raw, 0, 0, &tag, b"secret", None, "delivery-1", &mut cache).is_ok());
/// ```
#[expect(clippy::too_many_arguments, reason = "explicit ingress inputs stay auditable")]
pub fn verify_ingress(
    raw: &[u8],
    event_ts_ms: i64,
    now_ms: i64,
    tag: &[u8; 32],
    secret: &[u8],
    previous_secret: Option<&[u8]>,
    delivery_id: &str,
    cache: &mut WebhookIdCache,
) -> Result<VerifiedWebhook, DomainError> {
    verify_ingress_with_window(raw, event_ts_ms, now_ms, tag, secret, previous_secret, delivery_id, cache, FRESHNESS_WINDOW_MS)
}

/// Verifies tag, freshness and deduplication under a caller-chosen window.
///
/// # Errors
///
/// Returns [`DomainError`] like [`verify_ingress`].
#[expect(clippy::too_many_arguments, reason = "verification inputs are independent signed fields plus the chosen window")]
pub fn verify_ingress_with_window(
    raw: &[u8],
    event_ts_ms: i64,
    now_ms: i64,
    tag: &[u8; 32],
    secret: &[u8],
    previous_secret: Option<&[u8]>,
    delivery_id: &str,
    cache: &mut WebhookIdCache,
    window_ms: i64,
) -> Result<VerifiedWebhook, DomainError> {
    let lower = now_ms.checked_sub(window_ms).ok_or_else(|| {
        DomainError::new(
            ErrorKind::InvalidInput,
            "FACADE_WEBHOOK_TIME_OVERFLOW",
            "freshness lower bound overflow",
        )
    })?;
    let upper = now_ms.checked_add(window_ms).ok_or_else(|| {
        DomainError::new(
            ErrorKind::InvalidInput,
            "FACADE_WEBHOOK_TIME_OVERFLOW",
            "freshness upper bound overflow",
        )
    })?;
    if event_ts_ms < lower || event_ts_ms > upper {
        return Err(DomainError::new(
            ErrorKind::Forbidden,
            "FACADE_WEBHOOK_STALE",
            "webhook timestamp outside freshness window",
        ));
    }
    verify_webhook_signature(secret, previous_secret, raw, tag).map_err(DomainError::from)?;
    if cache.check_and_insert(delivery_id) {
        return Err(DomainError::new(
            ErrorKind::Forbidden,
            "FACADE_WEBHOOK_REPLAY",
            "webhook delivery id replayed",
        ));
    }
    Ok(VerifiedWebhook {
        bytes: raw.to_vec(),
        delivery_id: String::from(delivery_id),
    })
}

#[cfg(test)]
mod tests {
    use orion_crypto::hmac_sha256;

    use super::*;

    fn tag(secret: &[u8], raw: &[u8]) -> [u8; 32] {
        hmac_sha256(secret, raw)
    }

    #[test]
    fn freshness_window_has_two_independent_bounds() {
        let raw = br#"{ "b":1, "a":2 }"#;
        let expected = tag(b"secret", raw);
        let cases = [
            (-300_001_i64, "SEC_STALE_LOW"),
            (-300_000, "OK_LOW"),
            (300_000, "OK_HIGH"),
            (300_001, "SEC_STALE_HIGH"),
        ];
        for (delta, id) in cases {
            let mut cache = WebhookIdCache::new(8);
            let result = verify_ingress(raw, delta, 0, &expected, b"secret", None, id, &mut cache);
            let rejected = delta == -300_001 || delta == 300_001;
            assert_eq!(result.is_err(), rejected, "delta {delta}");
            if let Ok(verified) = result {
                assert_eq!(verified.bytes, raw.to_vec());
            } else {
                assert_eq!(
                    result.unwrap_err().code(),
                    "FACADE_WEBHOOK_STALE",
                    "delta {delta}"
                );
            }
        }
    }

    #[test]
    fn every_raw_byte_is_covered_by_the_tag() {
        let raw = br#"{ "b":1, "a":2 }"#;
        let expected = tag(b"secret", raw);
        let mut altered = raw.to_vec();
        altered[3] = b'c';
        let mut cache = WebhookIdCache::new(8);
        assert_eq!(
            verify_ingress(&altered, 0, 0, &expected, b"secret", None, "altered", &mut cache)
                .unwrap_err()
                .code(),
            "SEC_INVALID_WEBHOOK_SIGNATURE"
        );
    }

    #[test]
    fn replayed_delivery_id_is_rejected() {
        let raw = b"payload";
        let expected = tag(b"secret", raw);
        let mut cache = WebhookIdCache::new(8);
        assert!(verify_ingress(raw, 0, 0, &expected, b"secret", None, "id-1", &mut cache).is_ok());
        assert_eq!(
            verify_ingress(raw, 0, 0, &expected, b"secret", None, "id-1", &mut cache)
                .unwrap_err()
                .code(),
            "FACADE_WEBHOOK_REPLAY"
        );
    }

    #[test]
    fn frozen_webhook_corpus_verifies_at_least_one_seed() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../security/tests/corpus/webhook");
        let mut accepted = 0_usize;
        let mut count = 0_usize;
        for entry in std::fs::read_dir(&dir).expect("webhook corpus").flatten() {
            let bytes = std::fs::read(entry.path()).expect("seed");
            if bytes.len() < 64 {
                continue;
            }
            let mut expected = [0_u8; 32];
            expected.copy_from_slice(&bytes[..32]);
            let mut cache = WebhookIdCache::new(8);
            let id = entry.path().to_string_lossy().to_string();
            if verify_ingress(&bytes[48..], 0, 0, &expected, &bytes[32..48], None, &id, &mut cache)
                .is_ok()
            {
                accepted += 1;
            }
            count += 1;
        }
        assert!(count >= 4, "corpus must keep four frozen seeds");
        assert!(accepted >= 1, "at least one frozen HMAC must verify");
    }

    #[test]
    fn caller_chosen_freshness_window_applies() {
        let raw = br#"{ "b":1, "a":2 }"#;
        let expected = tag(b"secret", raw);
        let mut cache = WebhookIdCache::new(8);
        assert!(verify_ingress_with_window(raw, -50, 0, &expected, b"secret", None, "w-1", &mut cache, 10).is_err(), "outside the chosen 10 ms window");
        assert!(verify_ingress_with_window(raw, -5, 0, &expected, b"secret", None, "w-2", &mut cache, 10).is_ok(), "inside the chosen window");
        assert!(verify_ingress(raw, -50, 0, &expected, b"secret", None, "w-3", &mut cache).is_ok(), "default window still admits");
    }

}
