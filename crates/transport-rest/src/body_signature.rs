//! Canonical body signatures for request verification and response signing.
//!
//! The canonical string is
//! `timestamp\nMETHOD\npath\nquery\nhex(sha256(body))` with the
//! timestamp in unix seconds. Verification checks, in order: header
//! presence, body size cap, freshness window, then the signature —
//! so captures outside the window are rejected before any verifier
//! work. Signing is abstracted behind [`BodySigner`] so asymmetric
//! adapters (consumer-supplied) plug into the same middleware as the
//! built-in HMAC signer. The core ships the check; wiring it before
//! dispatch on strict routes is the consumer's composition
//! obligation — absent or invalid signatures must never reach the
//! handler.
//!
//! `path` and `query` are the raw request components (no
//! percent-decoding or normalization); values containing CR/LF are
//! rejected so the newline-joined chain stays unambiguous.
//! By default a verbatim capture replays within the freshness
//! window (future timestamps inside the window are likewise
//! accepted, being signature-bound). Enable
//! [`BodySignatureVerifier::with_replay_guard`] for nonce-bound
//! anti-replay, or compose this below an idempotency layer.

use std::sync::Arc;

use orion_contracts::Clock;
use orion_crypto::{hmac_sha256, sha256, verify_hmac_sha256};

use crate::error::RestError;
use crate::http_types::HttpRequest;
use crate::method::HttpMethod;

/// Default maximum signable body size (1 MiB).
pub const DEFAULT_MAX_BODY_BYTES: usize = 1_048_576;

const HEADER_SIGNATURE: &str = "x-signature";
const HEADER_KEY_ID: &str = "x-signature-key-id";
const HEADER_TIMESTAMP: &str = "x-signature-timestamp";
const HEADER_NONCE: &str = "x-signature-nonce";

fn valid_key_id(key_id: &str) -> bool {
    !key_id.is_empty()
        && key_id.len() <= 128
        && !key_id.chars().any(|c| c.is_whitespace() || c.is_control())
}

fn has_control_separator(text: &str) -> bool {
    text.contains('\n') || text.contains('\r')
}

struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> orion_contracts::Timestamp {
        let millis = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
        orion_contracts::Timestamp::from_unix_millis(millis)
    }
}

/// Signer/verifier abstraction over the canonical bytes.
pub trait BodySigner: Send + Sync {
    /// Signs canonical bytes under `key_id`.
    ///
    /// # Errors
    ///
    /// Returns [`RestError::BadRequest`] when `key_id` is not configured.
    fn sign(&self, key_id: &str, canonical: &[u8]) -> Result<Vec<u8>, RestError>;

    /// Verifies `signature` over canonical bytes under `key_id`.
    ///
    /// # Errors
    ///
    /// Returns [`RestError::BadRequest`] on any mismatch (unknown key
    /// included) with a single anti-oracle message.
    fn verify(&self, key_id: &str, canonical: &[u8], signature: &[u8]) -> Result<(), RestError>;
}

/// HMAC-SHA256 [`BodySigner`] over a single consumer-supplied secret.
#[derive(Clone)]
pub struct HmacBodySigner {
    key_id: String,
    secret: Vec<u8>,
}

impl std::fmt::Debug for HmacBodySigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HmacBodySigner")
            .field("key_id", &self.key_id)
            .field("secret", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl HmacBodySigner {
    /// Creates an HMAC signer for `key_id` with the shared `secret`.
    ///
    /// # Errors
    ///
    /// Returns [`RestError::BadRequest`] for an empty secret (a
    /// publicly known HMAC key would forge anything) or an empty /
    /// whitespace / control-bearing `key_id`.
    pub fn try_new(key_id: impl Into<String>, secret: Vec<u8>) -> Result<Self, RestError> {
        let key_id = key_id.into();
        if !valid_key_id(&key_id) {
            return Err(RestError::BadRequest("invalid signing key id"));
        }
        if secret.is_empty() {
            return Err(RestError::BadRequest("empty signing secret"));
        }
        Ok(Self { key_id, secret })
    }
}

impl BodySigner for HmacBodySigner {
    fn sign(&self, key_id: &str, canonical: &[u8]) -> Result<Vec<u8>, RestError> {
        if key_id != self.key_id {
            return Err(RestError::BadRequest("unknown signing key"));
        }
        Ok(hmac_sha256(&self.secret, canonical).to_vec())
    }

    fn verify(&self, key_id: &str, canonical: &[u8], signature: &[u8]) -> Result<(), RestError> {
        let mismatch = RestError::BadRequest("body signature mismatch");
        if key_id != self.key_id {
            return Err(mismatch);
        }
        let Ok(expected) = <[u8; 32]>::try_from(signature) else {
            return Err(mismatch);
        };
        if verify_hmac_sha256(&self.secret, canonical, &expected) {
            Ok(())
        } else {
            Err(mismatch)
        }
    }
}

/// Headers produced by [`BodySignatureVerifier::sign_response`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedResponseHeaders {
    /// Signing key identifier.
    pub key_id: String,
    /// Signing instant (unix seconds) as sent on the wire.
    pub timestamp_secs: u64,
    /// Lowercase hex signature.
    pub signature_hex: String,
}

impl SignedResponseHeaders {
    /// Renders the three signature headers in wire order.
    #[must_use]
    pub fn to_headers(&self) -> Vec<(String, String)> {
        vec![
            (String::from(HEADER_KEY_ID), self.key_id.clone()),
            (String::from(HEADER_TIMESTAMP), self.timestamp_secs.to_string()),
            (String::from(HEADER_SIGNATURE), self.signature_hex.clone()),
        ]
    }
}

/// Strict body-signature middleware for one route family.
#[derive(Clone)]
pub struct BodySignatureVerifier {
    signer: Arc<dyn BodySigner>,
    key_id: String,
    max_skew_secs: u64,
    max_body_bytes: usize,
    clock: Arc<dyn Clock + Send + Sync>,
    replay_guard: Option<Arc<replay_impl::ReplayGuard>>,
}

impl std::fmt::Debug for BodySignatureVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BodySignatureVerifier")
            .field("key_id", &self.key_id)
            .field("max_skew_secs", &self.max_skew_secs)
            .field("max_body_bytes", &self.max_body_bytes)
            .finish_non_exhaustive()
    }
}

impl BodySignatureVerifier {
    /// Creates middleware signing/verifying under `key_id` within
    /// a ±`max_skew_secs` freshness window (system clock).
    ///
    /// # Errors
    ///
    /// Returns [`RestError::BadRequest`] for an empty / whitespace /
    /// control-bearing `key_id`.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::sync::Arc;
    ///
    /// use orion_transport_rest::{BodySignatureVerifier, BodySigner, HmacBodySigner};
    ///
    /// let signer: Arc<dyn BodySigner> =
    ///     Arc::new(HmacBodySigner::try_new("key-1", b"shared-secret".to_vec()).expect("valid"));
    /// let middleware =
    ///     BodySignatureVerifier::try_new(signer, "key-1", 300).expect("valid key id");
    /// assert!(format!("{middleware:?}").contains("key-1"));
    /// ```
    pub fn try_new(
        signer: Arc<dyn BodySigner>,
        key_id: impl Into<String>,
        max_skew_secs: u64,
    ) -> Result<Self, RestError> {
        let key_id = key_id.into();
        if !valid_key_id(&key_id) {
            return Err(RestError::BadRequest("invalid signing key id"));
        }
        Ok(Self {
            signer,
            key_id,
            max_skew_secs,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            clock: Arc::new(SystemClock),
            replay_guard: None,
        })
    }

    /// Replaces the clock (deterministic tests, injected time sources).
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock + Send + Sync>) -> Self {
        self.clock = clock;
        self
    }

    /// Caps signable bodies at `max_bytes` (default 1 MiB).
    #[must_use]
    pub const fn with_max_body_bytes(mut self, max_body_bytes: usize) -> Self {
        self.max_body_bytes = max_body_bytes;
        self
    }

    /// Builds the canonical string for one request head plus body.
    #[must_use]
    pub fn canonical(
        &self,
        method: HttpMethod,
        path: &str,
        query: &str,
        body: &[u8],
        timestamp_secs: u64,
    ) -> Vec<u8> {
        let digest = hex_encode(&sha256(body));
        format!("{timestamp_secs}\n{}\n{path}\n{query}\n{digest}", method.as_str()).into_bytes()
    }

    /// Verifies the signature headers on `request` in strict order:
    /// presence, size cap, freshness, key pin, signature, and (only
    /// when the replay guard is enabled) nonce recording. The
    /// presented `x-signature-key-id` must equal the middleware key;
    /// signer errors collapse to the single mismatch message.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::sync::Arc;
    ///
    /// use orion_contracts::{Clock, Timestamp};
    /// use orion_transport_rest::{
    ///     BodySignatureVerifier, BodySigner, HmacBodySigner, HttpMethod, HttpRequest,
    /// };
    ///
    /// struct StubEpochClock;
    ///
    /// impl Clock for StubEpochClock {
    ///     fn now(&self) -> Timestamp {
    ///         Timestamp::from_unix_millis(1_700_000_000_000)
    ///     }
    /// }
    ///
    /// let signer: Arc<dyn BodySigner> =
    ///     Arc::new(HmacBodySigner::try_new("key-1", b"shared-secret".to_vec()).expect("valid"));
    /// let middleware = BodySignatureVerifier::try_new(signer, "key-1", 300)
    ///     .expect("valid key id")
    ///     .with_clock(Arc::new(StubEpochClock));
    /// let signed = middleware
    ///     .sign_response(HttpMethod::Post, "/orders", "", b"{}", 1_700_000_000)
    ///     .expect("signs");
    /// let request = HttpRequest::new(
    ///     HttpMethod::Post,
    ///     "/orders",
    ///     "",
    ///     &signed.to_headers(),
    ///     b"{}",
    ///     0,
    /// );
    /// middleware.verify_request(&request).expect("verifies");
    /// let tampered = HttpRequest::new(
    ///     HttpMethod::Post,
    ///     "/orders",
    ///     "",
    ///     &signed.to_headers(),
    ///     br#"{"item":2}"#,
    ///     0,
    /// );
    /// assert!(middleware.verify_request(&tampered).is_err());
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`RestError::BadRequest`] for missing/stale/mismatched
    /// signatures, or [`RestError::PayloadLimitExceeded`] over the cap.
    pub fn verify_request(&self, request: &HttpRequest) -> Result<(), RestError> {
        let (key_id, timestamp_raw, signature_hex) = (
            request.header(HEADER_KEY_ID),
            request.header(HEADER_TIMESTAMP),
            request.header(HEADER_SIGNATURE),
        );
        let (Some(key_id), Some(timestamp_raw), Some(signature_hex)) =
            (key_id, timestamp_raw, signature_hex)
        else {
            return Err(RestError::BadRequest("missing body signature"));
        };
        if request.body().len() > self.max_body_bytes {
            return Err(RestError::PayloadLimitExceeded);
        }
        let timestamp_secs: u64 = timestamp_raw
            .trim()
            .parse()
            .map_err(|_parse| RestError::BadRequest("invalid body signature timestamp"))?;
        let now_secs = u64::try_from(self.clock.now_millis() / 1000).unwrap_or(0);
        let skew = now_secs.abs_diff(timestamp_secs);
        if skew > self.max_skew_secs {
            return Err(RestError::BadRequest("stale body signature"));
        }
        if key_id != self.key_id || has_control_separator(request.path()) || has_control_separator(request.query()) {
            return Err(RestError::BadRequest("body signature mismatch"));
        }
        let guarded_nonce = if self.replay_guard.is_some() {
            match request.header(HEADER_NONCE) {
                Some(nonce) if replay_impl::valid_nonce(nonce) => Some(nonce),
                _ => return Err(RestError::BadRequest("body signature mismatch")),
            }
        } else {
            None
        };
        let signature = hex_decode(signature_hex)
            .ok_or(RestError::BadRequest("body signature mismatch"))?;
        let canonical = match guarded_nonce {
            Some(nonce) => self.canonical_with_nonce(
                request.method(),
                request.path(),
                request.query(),
                request.body(),
                timestamp_secs,
                nonce,
            ),
            None => self.canonical(
                request.method(),
                request.path(),
                request.query(),
                request.body(),
                timestamp_secs,
            ),
        };
        self.signer
            .verify(key_id, &canonical, &signature)
            .map_err(|_err| RestError::BadRequest("body signature mismatch"))?;
        if let (Some(guard), Some(nonce)) = (&self.replay_guard, guarded_nonce) {
            let expires_at = i64::try_from(timestamp_secs)
                .unwrap_or(i64::MAX)
                .saturating_add(i64::try_from(self.max_skew_secs).unwrap_or(i64::MAX));
            let now = i64::try_from(now_secs).unwrap_or(0);
            if !guard.check_and_record(key_id, nonce, expires_at, now) {
                return Err(RestError::BadRequest("body signature mismatch"));
            }
        }
        Ok(())
    }

    /// Signs a response with this middleware's key at `timestamp_secs`.
    ///
    /// # Errors
    ///
    /// Returns [`RestError::PayloadLimitExceeded`] over the body
    /// cap, [`RestError::BadRequest`] for control-bearing path/query
    /// or when the configured key is unknown to the signer.
    pub fn sign_response(
        &self,
        method: HttpMethod,
        path: &str,
        query: &str,
        body: &[u8],
        timestamp_secs: u64,
    ) -> Result<SignedResponseHeaders, RestError> {
        if body.len() > self.max_body_bytes {
            return Err(RestError::PayloadLimitExceeded);
        }
        if has_control_separator(path) || has_control_separator(query) {
            return Err(RestError::BadRequest("invalid body signature input"));
        }
        let canonical = self.canonical(method, path, query, body, timestamp_secs);
        let signature = self.signer.sign(&self.key_id, &canonical)?;
        Ok(SignedResponseHeaders {
            key_id: self.key_id.clone(),
            timestamp_secs,
            signature_hex: hex_encode(&signature),
        })
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut index = 0;
    while index < bytes.len() {
        let high = hex_value(bytes[index])?;
        let low = hex_value(bytes[index + 1])?;
        out.push((high << 4) | low);
        index += 2;
    }
    Some(out)
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[path = "body_signature_replay.rs"]
mod replay_impl;

pub use replay_impl::GuardedSignatureHeaders;

#[cfg(feature = "tls")]
#[path = "body_signature_rsa.rs"]
mod rsa_impl;

#[cfg(feature = "tls")]
pub use rsa_impl::RsaBodySigner;
