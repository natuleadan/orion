//! Opt-in nonce replay guard for body signatures.
//!
//! The guard is off by default: verification then uses the plain
//! canonical form and a verbatim capture replays inside the freshness
//! window. Enabling it requires a valid nonce on every request, binds
//! the nonce into an extended canonical form, and remembers each
//! nonce until its signature leaves the freshness window. Memory is
//! bounded and fails closed: a full guard rejects new nonces instead
//! of evicting live entries. Guard state is per middleware instance
//! in process memory (shared only by clones made after enabling, not
//! across replicas or restarts), and recording happens at
//! verification before the handler runs, with no release path.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use orion_crypto::sha256;

use super::{BodySignatureVerifier, HEADER_KEY_ID, HEADER_NONCE, HEADER_TIMESTAMP, hex_encode, has_control_separator};
use crate::error::RestError;
use crate::method::HttpMethod;

/// Bounded store of seen nonces with their expiry instants.
pub(crate) struct ReplayGuard {
    capacity: usize,
    seen: Mutex<HashMap<String, i64>>,
}

impl ReplayGuard {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            seen: Mutex::new(HashMap::new()),
        }
    }

    /// Records `nonce` when unseen and below capacity; prunes expired
    /// entries first. Returns `false` on replay or when full.
    pub(crate) fn check_and_record(&self, key_id: &str, nonce: &str, expires_at_secs: i64, now_secs: i64) -> bool {
        let Ok(mut seen) = self.seen.lock() else {
            return false;
        };
        seen.retain(|_, expires| *expires >= now_secs);
        let key = format!("{key_id}\u{1f}{nonce}");
        if seen.contains_key(&key) || seen.len() >= self.capacity {
            return false;
        }
        seen.insert(key, expires_at_secs);
        true
    }
}

pub(crate) fn valid_nonce(nonce: &str) -> bool {
    !nonce.is_empty()
        && nonce.len() <= 128
        && !nonce.chars().any(|character| character.is_whitespace() || character.is_control())
}

/// Headers produced by [`BodySignatureVerifier::sign_with_nonce`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardedSignatureHeaders {
    /// Signing key identifier.
    pub key_id: String,
    /// Signing instant (unix seconds) as sent on the wire.
    pub timestamp_secs: u64,
    /// Single-use nonce bound into the guarded canonical form.
    pub nonce: String,
    /// Lowercase hex signature.
    pub signature_hex: String,
}

impl GuardedSignatureHeaders {
    /// Renders the four signature headers in wire order.
    #[must_use]
    pub fn to_headers(&self) -> Vec<(String, String)> {
        vec![
            (String::from(HEADER_KEY_ID), self.key_id.clone()),
            (String::from(HEADER_TIMESTAMP), self.timestamp_secs.to_string()),
            (String::from(HEADER_NONCE), self.nonce.clone()),
            (String::from(super::HEADER_SIGNATURE), self.signature_hex.clone()),
        ]
    }
}

impl BodySignatureVerifier {
    /// Enables the nonce replay guard with room for `capacity` live
    /// nonces (minimum 1). Guarded verification then requires a valid
    /// nonce (unique per key until expiry, at most 128 bytes, no
    /// whitespace or control characters) bound into the extended
    /// canonical form. Nonces should be unpredictable when several
    /// signers share one key; a nonce is not a secret. Size the
    /// capacity per instance as signed rate times worst-case
    /// retention (twice the skew window) plus burst. Enabling twice
    /// keeps the first guard and its recorded nonces.
    #[must_use]
    pub fn with_replay_guard(mut self, capacity: usize) -> Self {
        if self.replay_guard.is_none() {
            self.replay_guard = Some(Arc::new(ReplayGuard::new(capacity)));
        }
        self
    }

    /// Builds the guarded canonical form: the plain canonical lines
    /// plus the nonce as a final line. Only guarded verification uses
    /// this form; the plain [`BodySignatureVerifier::canonical`]
    /// wire format is unchanged. Like `canonical`, this builder does
    /// not validate its inputs; the sign and verify paths do.
    #[must_use]
    pub fn canonical_with_nonce(
        &self,
        method: HttpMethod,
        path: &str,
        query: &str,
        body: &[u8],
        timestamp_secs: u64,
        nonce: &str,
    ) -> Vec<u8> {
        let digest = hex_encode(&sha256(body));
        format!("{timestamp_secs}\n{}\n{path}\n{query}\n{digest}\n{nonce}", method.as_str()).into_bytes()
    }

    /// Signs guarded headers for one request at `timestamp_secs` with
    /// a single-use `nonce`. The resulting headers verify only
    /// against a guarded verifier; enabling the guard on the signer
    /// instance alone enables nothing.
    ///
    /// # Errors
    ///
    /// Returns [`RestError::PayloadLimitExceeded`] over the body cap,
    /// [`RestError::BadRequest`] for control-bearing path, query, or
    /// nonce input, or when the configured key is unknown to the signer.
    pub fn sign_with_nonce(
        &self,
        method: HttpMethod,
        path: &str,
        query: &str,
        body: &[u8],
        timestamp_secs: u64,
        nonce: &str,
    ) -> Result<GuardedSignatureHeaders, RestError> {
        if body.len() > self.max_body_bytes {
            return Err(RestError::PayloadLimitExceeded);
        }
        if has_control_separator(path) || has_control_separator(query) || !valid_nonce(nonce) {
            return Err(RestError::BadRequest("invalid body signature input"));
        }
        let canonical = self.canonical_with_nonce(method, path, query, body, timestamp_secs, nonce);
        let signature = self.signer.sign(&self.key_id, &canonical)?;
        Ok(GuardedSignatureHeaders {
            key_id: self.key_id.clone(),
            timestamp_secs,
            nonce: String::from(nonce),
            signature_hex: hex_encode(&signature),
        })
    }
}
