//! Opt-in whole-body response encryption as a call interceptor.
//!
//! When the request declares `x-body-encryption: aead-v1`, successful
//! response payloads are sealed under a fresh per-message DEK
//! (envelope v2) before they leave the pipeline: plaintext never
//! appears in the serialized payload. Oversized payloads fail the
//! call closed instead of leaking unencrypted. Inbound decryption is
//! the transport extractor's job
//! (`EncryptedBody` in `orion-transport-rest`); streaming/SSE bodies
//! must not be routed through this interceptor (register it only on
//! routes serving whole buffered bodies).
//!
//! Composition obligations:
//! - The [`EntropySource`] **must be
//!   CSPRNG-backed** (OS randomness). A deterministic source makes
//!   DEKs and nonces predictable; the counter source in the unit
//!   tests is a test double only.
//! - Error recoveries run after this interceptor, so wrap
//!   consumer filters in [`SealingErrorRecoverer`] or their
//!   recovered payloads bypass sealing. Undecorated filters are the
//!   documented exemption; the decorator closes it per request.
//! - With a response cache, register `ResponseCache` so
//!   the cache stores plaintext and sealing runs last: seal-then-cache
//!   would double-seal on hits.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use orion_contracts::{BoxFuture, CallContext, DomainError, ErrorKind, EntropySource, OperationCall, OperationOutput};
use orion_crypto::{AeadCipher, BODY_ENCRYPTION_RESPONSE_AAD, SecretBytes};

use crate::interceptor::{InvocationInterceptor, ErrorRecoverer};

/// Default maximum encryptable response body (1 MiB).
pub const DEFAULT_MAX_BODY_BYTES: usize = 1_048_576;

/// Seals successful response payloads on request.
///
/// The payload cap bounds **plaintext** bytes; sealed envelopes add
/// `orion_crypto::ENVELOPE_V2_OVERHEAD` bytes, which receivers must
/// allow for in their own envelope cap.
///
/// # Examples
///
/// ```
/// use std::collections::BTreeMap;
/// use std::future::Future;
/// use std::sync::{Arc, Mutex};
/// use std::task::{Context, Poll, Waker};
///
/// use orion_contracts::{
///     CallContext, CancellationToken, CorrelationId, DomainError, EntropySource,
///     OperationCall, OperationOutput, ProjectionRole, ReadConsistency, TenantScope, Uuid,
/// };
/// use orion_crypto::{AeadCipher, BODY_ENCRYPTION_RESPONSE_AAD, SecretBytes};
/// use orion_server::BodyEncryption;
/// use orion_server::InvocationInterceptor;
///
/// // Example-only deterministic source; production wiring must be
/// // CSPRNG-backed (see the module-level obligation).
/// struct Ones;
///
/// impl EntropySource for Ones {
///     fn fill_bytes(&mut self, dest: &mut [u8]) {
///         dest.fill(1);
///     }
/// }
///
/// fn block_on<F: Future>(future: F) -> F::Output {
///     let mut future = Box::pin(future);
///     let waker = Waker::noop();
///     let mut context = Context::from_waker(waker);
///     match future.as_mut().poll(&mut context) {
///         Poll::Ready(output) => output,
///         Poll::Pending => panic!("sealing future must be immediately ready"),
///     }
/// }
///
/// let cipher = Arc::new(AeadCipher::new(1, SecretBytes::new([7_u8; 32])));
/// let interceptor = BodyEncryption::new(Arc::clone(&cipher), Box::new(Ones));
/// let ctx = CallContext::new(
///     TenantScope::Global,
///     CorrelationId::new(Uuid::from_bytes([2; 16])),
///     CancellationToken::new(),
///     ReadConsistency::Primary,
///     ProjectionRole::Authenticated,
/// );
/// let call = OperationCall {
///     operation: String::from("orders.create"),
///     payload: Vec::new(),
///     metadata: BTreeMap::new(),
/// };
/// let headers = BTreeMap::from([(String::from("x-body-encryption"), String::from("aead-v1"))]);
/// let mut outcome: Result<OperationOutput, DomainError> = Ok(OperationOutput {
///     status: 200,
///     payload: b"secret".to_vec(),
///     metadata: BTreeMap::new(),
/// });
/// block_on(interceptor.after(&ctx, &call, &headers, &mut outcome)).expect("seals");
/// let sealed = outcome.expect("sealed output");
/// assert_ne!(sealed.payload, b"secret");
/// assert_eq!(
///     cipher.open(BODY_ENCRYPTION_RESPONSE_AAD, &sealed.payload).expect("opens"),
///     b"secret"
/// );
/// ```
#[derive(Clone)]
pub struct BodyEncryption {
    cipher: Arc<AeadCipher>,
    entropy: Arc<Mutex<Box<dyn EntropySource + Send>>>,
    max_body_bytes: usize,
}

impl std::fmt::Debug for BodyEncryption {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BodyEncryption")
            .field("max_body_bytes", &self.max_body_bytes)
            .finish_non_exhaustive()
    }
}

impl BodyEncryption {
    /// Creates an interceptor sealing with `cipher` and `entropy`.
    #[must_use]
    pub fn new(cipher: Arc<AeadCipher>, entropy: Box<dyn EntropySource + Send>) -> Self {
        Self {
            cipher,
            entropy: Arc::new(Mutex::new(entropy)),
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
        }
    }

    /// Caps encryptable payloads at `max_body_bytes` (default 1 MiB).
    #[must_use]
    pub const fn with_max_body_bytes(mut self, max_body_bytes: usize) -> Self {
        self.max_body_bytes = max_body_bytes;
        self
    }

    /// Returns the configured payload cap.
    #[must_use]
    pub const fn max_body_bytes(&self) -> usize {
        self.max_body_bytes
    }

    fn fill(&self, dest: &mut [u8]) -> Result<(), DomainError> {
        // Fail closed on poison: a generator that panicked mid-fill
        // may repeat state (wrap-nonce reuse is catastrophic here).
        let mut entropy = self.entropy.lock().map_err(|_poisoned| {
            DomainError::new(
                ErrorKind::Internal,
                "BODY_ENCRYPT_FAILED",
                "response body encryption failed",
            )
        })?;
        entropy.fill_bytes(dest);
        Ok(())
    }

    /// Seals one output payload in place, stripping length/validator
    /// metadata that describes the plaintext, not the envelope.
    fn seal_output(&self, output: &mut OperationOutput) -> Result<(), DomainError> {
        if output.payload.len() > self.max_body_bytes {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "BODY_ENCRYPTION_TOO_LARGE",
                "response body exceeds encryption cap",
            ));
        }
        let mut dek_bytes = [0_u8; 32];
        self.fill(&mut dek_bytes)?;
        let dek = SecretBytes::new(dek_bytes);
        let mut wrap_nonce = [0_u8; 24];
        self.fill(&mut wrap_nonce)?;
        let mut payload_nonce = [0_u8; 24];
        self.fill(&mut payload_nonce)?;
        let sealed = self
            .cipher
            .seal_v2(&dek, &wrap_nonce, &payload_nonce, BODY_ENCRYPTION_RESPONSE_AAD, &output.payload)
            .map_err(|_err| {
                DomainError::new(
                    ErrorKind::Internal,
                    "BODY_ENCRYPT_FAILED",
                    "response body encryption failed",
                )
            })?;
        output.payload = sealed;
        output.metadata.retain(|name, _| {
            !name.eq_ignore_ascii_case("content-length")
                && !name.eq_ignore_ascii_case("etag")
                && !name.eq_ignore_ascii_case("content-encoding")
        });
        output
            .metadata
            .insert(String::from("x-body-encryption"), String::from("aead-v1"));
        Ok(())
    }

    fn opted_in(headers: &BTreeMap<String, String>) -> bool {
        headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("x-body-encryption")
                && value.trim().eq_ignore_ascii_case("aead-v1")
        })
    }
}

impl InvocationInterceptor for BodyEncryption {
    fn after<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _call: &'a OperationCall,
        headers: &'a BTreeMap<String, String>,
        outcome: &'a mut Result<OperationOutput, DomainError>,
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async move {
            if !Self::opted_in(headers) {
                return Ok(());
            }
            let Ok(output) = outcome else {
                return Ok(());
            };
            self.seal_output(output)
        })
    }
}

/// Error-recovery decorator that seals recovered payloads.
///
/// Error recoverers run after interceptor `after` phases, so a
/// plain recovery would bypass this crate's sealing. Wrap a
/// consumer filter with this decorator: on the pipeline path
/// (`try_recover_with_headers`) an opted-in recovery is sealed exactly
/// like a handler success, and a recovery that cannot be sealed
/// (oversized or entropy failure) is dropped so the original error
/// propagates translated instead. The plain [`ErrorRecoverer::try_recover`]
/// entry point carries no headers and therefore delegates unsealed;
/// the pipeline always consults the headers-aware entry point.
#[derive(Debug, Clone)]
pub struct SealingErrorRecoverer<F> {
    inner: F,
    sealer: BodyEncryption,
}

impl<F> SealingErrorRecoverer<F> {
    /// Wraps `inner` so its recoveries are sealed on request.
    #[must_use]
    pub fn new(inner: F, sealer: BodyEncryption) -> Self {
        Self { inner, sealer }
    }

    /// Returns the wrapped filter.
    #[must_use]
    pub const fn inner(&self) -> &F {
        &self.inner
    }
}

impl<F: ErrorRecoverer> ErrorRecoverer for SealingErrorRecoverer<F> {
    fn try_recover<'a>(
        &'a self,
        ctx: &'a CallContext,
        error: &'a DomainError,
    ) -> BoxFuture<'a, Option<OperationOutput>> {
        self.inner.try_recover(ctx, error)
    }

    fn try_recover_with_headers<'a>(
        &'a self,
        ctx: &'a CallContext,
        headers: &'a BTreeMap<String, String>,
        error: &'a DomainError,
    ) -> BoxFuture<'a, Option<OperationOutput>> {
        Box::pin(async move {
            let mut recovered = self.inner.try_recover(ctx, error).await?;
            if !BodyEncryption::opted_in(headers) {
                return Some(recovered);
            }
            // Fail closed: an unsealable recovery never ships plaintext.
            self.sealer.seal_output(&mut recovered).ok()?;
            Some(recovered)
        })
    }
}
