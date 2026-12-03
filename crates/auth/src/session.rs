//! M2M signatures, `AsymmetricSignatureVerifier` port, TOTP verifier, and cookie policy.
use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;
use orion_crypto::rfc_compat::Sha1Hasher;
use orion_contracts::Clock;
use orion_crypto::{ct_eq, hmac_sha256};
use crate::error::AccessFailure;
/// Zero-dependency port for plugging external Ed25519/ECDSA/HSM verifiers.
pub trait AsymmetricSignatureVerifier: Send + Sync {
 /// Verifies `signature` over `payload` for `key_id`.
 ///
 /// # Errors
 ///
 /// Returns [`AccessFailure::SignatureMismatch`] or [`AccessFailure::Unauthorized`].
    fn verify_asymmetric(&self, key_id: &str, payload: &[u8], signature: &[u8]) -> Result<(), AccessFailure>;
}
/// HMAC-SHA256 M2M signature verifier with timestamp skew, nonce anti-replay, and `grace_until` rotation.
#[derive(Clone)]
pub struct SignatureVerifier {
    active_secret: Vec<u8>,
    previous_secret: Option<(Vec<u8>, u64)>,
    max_skew_secs: u64,
    seen_nonces: BTreeSet<String>,
}
impl core::fmt::Debug for SignatureVerifier {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SignatureVerifier")
            .field("active_secret", &"[REDACTED]")
            .field("previous_secret", &self.previous_secret.as_ref().map(|(_, exp)| exp))
            .field("max_skew_secs", &self.max_skew_secs)
            .field("seen_nonces", &self.seen_nonces.len())
            .finish()
    }
}
impl SignatureVerifier {
 /// Creates a [`SignatureVerifier`].
    pub fn new(active_secret: impl Into<Vec<u8>>, max_skew_secs: u64) -> Self {
        Self {
            active_secret: active_secret.into(),
            previous_secret: None,
            max_skew_secs,
            seen_nonces: BTreeSet::new(),
        }
    }
 /// Configures a previous secret valid until `grace_until_secs`.
    #[must_use]
    pub fn with_previous_secret(mut self, secret: impl Into<Vec<u8>>, grace_until_secs: u64) -> Self {
        self.previous_secret = Some((secret.into(), grace_until_secs));
        self
    }
 /// Signs `(timestamp, nonce, payload)` using the active secret.
    pub fn sign(&self, timestamp_secs: u64, nonce: &str, payload: &[u8]) -> [u8; 32] {
        let mut msg = alloc::format!("{timestamp_secs}:{nonce}:").into_bytes();
        msg.extend_from_slice(payload);
        hmac_sha256(&self.active_secret, &msg)
    }
 /// Verifies `(timestamp, nonce, payload, sig)` against active or grace-period secret.
 ///
 /// # Errors
 ///
 /// Returns [`AccessFailure::TokenExpired`], [`AccessFailure::ReplayDetected`], or [`AccessFailure::SignatureMismatch`].
    pub fn verify(
        &mut self,
        timestamp_secs: u64,
        nonce: &str,
        payload: &[u8],
        sig: &[u8],
        now_secs: u64,
    ) -> Result<(), AccessFailure> {
        if now_secs.abs_diff(timestamp_secs) > self.max_skew_secs {
            return Err(AccessFailure::TokenExpired);
        }
        if self.seen_nonces.contains(nonce) {
            return Err(AccessFailure::ReplayDetected);
        }
        let mut msg = alloc::format!("{timestamp_secs}:{nonce}:").into_bytes();
        msg.extend_from_slice(payload);
        let expected = hmac_sha256(&self.active_secret, &msg);
        let active_ok = sig.len() == expected.len() && ct_eq(sig, &expected);
        let prev_ok = if let Some((ref prev, grace_until)) = self.previous_secret {
            now_secs <= grace_until && {
                let p_exp = hmac_sha256(prev, &msg);
                sig.len() == p_exp.len() && ct_eq(sig, &p_exp)
            }
        } else {
            false
        };
        if !active_ok && !prev_ok {
            return Err(AccessFailure::SignatureMismatch);
        }
        self.seen_nonces.insert(String::from(nonce));
        Ok(())
    }

    /// Verifies using `clock` as the time source, expiring `prev_secret` past `grace_until_secs`.
    ///
    /// # Errors
    ///
    /// Returns [`AccessFailure`] when skew, replay, or signature checks fail.
    /// Verifies against the key held by `ring` under `key_id`, honouring grace/expiry.
    ///
    /// The auth consumer no longer copies raw secrets: resolution goes through
    /// [`KeyRing`](orion_crypto::KeyRing), which rejects unknown or expired keys.
    ///
    /// Cheap checks run first: skew and replay short-circuit before key
    /// resolution and HMAC, so stale or replayed inputs never trigger crypto.
    ///
    /// # Errors
    ///
    /// Returns [`AccessFailure`] when the key is unknown/expired or the signature mismatches.
    #[expect(clippy::too_many_arguments, reason = "keyring verification threads id/time/nonce/payload/sig/clock")]
    pub fn verify_with_keyring<const N: usize>(
        &mut self,
        key_id: u32,
        timestamp_secs: u64,
        nonce: &str,
        payload: &[u8],
        sig: &[u8],
        now_secs: u64,
        ring: &orion_crypto::KeyRing<N>,
    ) -> Result<(), AccessFailure> {
        if now_secs.abs_diff(timestamp_secs) > self.max_skew_secs {
            return Err(AccessFailure::TokenExpired);
        }
        if self.seen_nonces.contains(nonce) {
            return Err(AccessFailure::ReplayDetected);
        }
        let mut key = Vec::new();
        ring.resolve(key_id, i64::try_from(now_secs.saturating_mul(1_000)).unwrap_or(i64::MAX))
            .map_err(|_unknown| AccessFailure::SignatureMismatch)?
            .with_exposed(|bytes: &[u8; N]| key.extend_from_slice(bytes));
        let mut msg = alloc::format!("{timestamp_secs}:{nonce}:").into_bytes();
        msg.extend_from_slice(payload);
        let expected = hmac_sha256(&key, &msg);
        let active_ok = sig.len() == expected.len() && ct_eq(sig, &expected);
        if !active_ok {
            return Err(AccessFailure::SignatureMismatch);
        }
        self.seen_nonces.insert(String::from(nonce));
        Ok(())
    }

    /// Verifies using `clock` as the time source for skew and grace checks.
    ///
    /// # Errors
    ///
    /// Returns [`AccessFailure`] when skew, replay, or signature checks fail.
    pub fn verify_with_clock(
        &mut self,
        timestamp_secs: u64,
        nonce: &str,
        payload: &[u8],
        sig: &[u8],
        clock: &dyn Clock,
    ) -> Result<(), AccessFailure> {
        let now_secs = u64::try_from(clock.now_millis().max(0) / 1_000).unwrap_or(0);
        self.verify(timestamp_secs, nonce, payload, sig, now_secs)
    }
}

/// Cookie attribute flags verified by [`validate_cookie_policy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CookieFlags {
 /// `Secure` attribute.
    pub secure: bool,
 /// `HttpOnly` attribute.
    pub http_only: bool,
 /// Whether a `Domain` attribute is set.
    pub has_domain: bool,
}
/// Validates `__Host-` and `__Secure-` cookie attributes.
///
/// # Errors
///
/// Returns [`AccessFailure::InvalidCookiePolicy`] if prefix security invariants fail.
pub fn validate_cookie_policy(
    name: &str,
    path: &str,
    flags: CookieFlags,
) -> Result<(), AccessFailure> {
    if name.starts_with("__Host-")
        && (!flags.secure || !flags.http_only || path != "/" || flags.has_domain)
    {
        return Err(AccessFailure::InvalidCookiePolicy);
    }
    if name.starts_with("__Secure-") && (!flags.secure || !flags.http_only) {
        return Err(AccessFailure::InvalidCookiePolicy);
    }
    Ok(())
}
/// RFC 6238 TOTP verifier with monotonic compare-and-swap anti-replay protection.
#[derive(Clone)]
pub struct TotpVerifier {
    secret: Vec<u8>,
    last_accepted_step: Option<u64>,
}
impl core::fmt::Debug for TotpVerifier {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TotpVerifier")
            .field("secret", &"[REDACTED]")
            .field("last_accepted_step", &self.last_accepted_step)
            .finish()
    }
}
impl TotpVerifier {
 /// Creates a [`TotpVerifier`]; secrets shorter than 16 bytes are rejected.
 ///
 /// # Errors
 ///
 /// Returns [`AccessFailure::Unauthorized`] if `secret` holds fewer than 16 bytes.
    pub fn new(secret: impl Into<Vec<u8>>) -> Result<Self, AccessFailure> {
        let bytes = secret.into();
        if bytes.len() < 16 {
            return Err(AccessFailure::Unauthorized);
        }
        Ok(Self {
            secret: bytes,
            last_accepted_step: None,
        })
    }
 /// Computes a 6-digit TOTP code for `step`.
    pub fn code_for_step(&self, step: u64) -> u32 {
        let mac = hmac_sha1(&self.secret, &step.to_be_bytes());
        let offset = usize::from(mac[19] & 0x0f);
        let bin = (u32::from(mac[offset] & 0x7f) << 24)
            | (u32::from(mac[offset + 1]) << 16)
            | (u32::from(mac[offset + 2]) << 8)
            | u32::from(mac[offset + 3]);
        bin % 1_000_000
    }
 /// Verifies `code` at `now_secs` (30s step, +-1 skew), rejecting any replayed step.
 ///
 /// # Errors
 ///
 /// Returns [`AccessFailure::ReplayDetected`] or [`AccessFailure::Unauthorized`].
    pub fn verify(&mut self, code: u32, now_secs: u64) -> Result<(), AccessFailure> {
        if code >= 1_000_000 {
            return Err(AccessFailure::Unauthorized);
        }
        let center = now_secs / 30;
        for step in [center.saturating_sub(1), center, center.saturating_add(1)] {
            let expected = self.code_for_step(step);
            if ct_eq(&expected.to_be_bytes(), &code.to_be_bytes()) {
                if let Some(last) = self.last_accepted_step
                    && step <= last
                {
                    return Err(AccessFailure::ReplayDetected);
                }
                self.last_accepted_step = Some(step);
                return Ok(());
            }
        }
        Err(AccessFailure::Unauthorized)
    }
 /// Verifies `code` for `subject`, enforcing the MFA lockout around it.
 ///
 /// The lock is checked before any crypto; success clears the failure
 /// record while any failure (including replays) counts toward the lock.
 ///
 /// # Errors
 ///
 /// Returns [`AccessFailure::AccountLocked`] while locked, else the inner result.
    pub fn verify_for_subject(
        &mut self,
        code: u32,
        now_secs: u64,
        subject: &str,
        guard: &mut crate::lockout::MfaLockout,
        now_ms: u64,
    ) -> Result<(), AccessFailure> {
        guard.check(subject, now_ms)?;
        match self.verify(code, now_secs) {
            Ok(()) => {
                guard.record_success(subject);
                Ok(())
            }
            Err(error) => {
                guard.record_failure(subject, now_ms);
                Err(error)
            }
        }
    }
}
fn hmac_sha1(key: &[u8], msg: &[u8]) -> [u8; 20] {
    let mut k = [0_u8; 64];
    if key.len() > 64 {
        let mut h = Sha1Hasher::new();
        h.update(key);
        k[..20].copy_from_slice(&h.finalize());
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36_u8; 64];
    let mut opad = [0x5c_u8; 64];
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = Sha1Hasher::new();
    inner.update(&ipad);
    inner.update(msg);
    let inner_digest = inner.finalize();
    let mut outer = Sha1Hasher::new();
    outer.update(&opad);
    outer.update(&inner_digest);
    outer.finalize()
}
/// Port for external relationship-based authorization (`ReBAC`) engines.
pub trait RelationAuthzPort: Send + Sync {
 /// Checks whether `subject` has `relation` on `object`.
 ///
 /// # Errors
 ///
 /// Returns [`AccessFailure::NotFound`] (anti-oracle) or [`AccessFailure::Forbidden`].
    fn check_relation(&self, subject: &str, relation: &str, object: &str) -> Result<(), AccessFailure>;
}
/// Masks unauthorized resource access as `404 NotFound` to prevent BOLA enumeration.
///
/// # Errors
///
/// Always returns [`AccessFailure::NotFound`] when `allowed` is `None`.
pub fn anti_oracle_guard<T>(allowed: Option<T>) -> Result<T, AccessFailure> {
    allowed.ok_or(AccessFailure::NotFound)
}
