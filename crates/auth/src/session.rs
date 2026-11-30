//! M2M signatures, `AsymmetricSignatureVerifier` port, `VolatileSessionStore`, TOTP CAS, and `RoleHierarchy`.
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;
use orion_crypto::rfc_compat::Sha1Hasher;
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
}
/// Session record stored in [`VolatileSessionStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRecord {
 /// Subject identifier.
    pub subject: String,
 /// Absolute expiration timestamp in seconds.
    pub abs_expires_at: u64,
 /// Idle expiration timestamp in seconds.
    pub idle_expires_at: u64,
}
/// Storage port for sessions, including upsert and destructive read.
pub trait SessionVaultPort {
    /// Inserts or replaces a session for `subject`.
    fn save(&mut self, session_id: &str, subject: &str, now_secs: u64);
    /// Removes and returns a session without validating its TTL.
    fn remove(&mut self, session_id: &str) -> Option<SessionRecord>;
}
/// In-memory session store with idle/absolute TTL, rotation, LRU and flash reads.
#[derive(Debug, Clone)]
pub struct VolatileSessionStore {
    idle_ttl_secs: u64,
    abs_ttl_secs: u64,
    max_per_subject: usize,
    sessions: BTreeMap<String, SessionRecord>,
    by_subject: BTreeMap<String, VecDeque<String>>,
}
impl VolatileSessionStore {
 /// Creates an [`VolatileSessionStore`].
    pub const fn new(idle_ttl_secs: u64, abs_ttl_secs: u64) -> Self {
        Self {
            idle_ttl_secs,
            abs_ttl_secs,
            max_per_subject: 0,
            sessions: BTreeMap::new(),
            by_subject: BTreeMap::new(),
        }
    }
 /// Caps concurrent sessions per subject with least-recently-used eviction.
 #[must_use]
    pub const fn with_max_sessions_per_subject(mut self, max: usize) -> Self {
        self.max_per_subject = max;
        self
    }
 /// Inserts a fresh session identifier for `subject`.
    pub fn create(&mut self, session_id: impl Into<String>, subject: impl Into<String>, now_secs: u64) {
        let session_id = session_id.into();
        let subject = subject.into();
        self.insert_record(session_id.clone(), subject.clone(), now_secs);
        self.register(&session_id, &subject);
    }
    fn insert_record(&mut self, session_id: String, subject: String, now_secs: u64) {
        self.sessions.insert(
            session_id,
            SessionRecord {
                subject,
                abs_expires_at: now_secs.saturating_add(self.abs_ttl_secs),
                idle_expires_at: now_secs.saturating_add(self.idle_ttl_secs),
            },
        );
    }
    fn register(&mut self, session_id: &str, subject: &str) {
        let queue = self.by_subject.entry(String::from(subject)).or_default();
        if let Some(position) = queue.iter().position(|id| id == session_id) {
            queue.remove(position);
        }
        queue.push_back(String::from(session_id));
        if self.max_per_subject > 0 && queue.len() > self.max_per_subject {
            if let Some(evicted) = queue.pop_front() {
                self.sessions.remove(&evicted);
            }
        }
    }
    fn promote(&mut self, session_id: &str, subject: &str) {
        if let Some(queue) = self.by_subject.get_mut(subject) {
            if let Some(position) = queue.iter().position(|id| id == session_id) {
                let id = queue.remove(position).expect("position exists");
                queue.push_back(id);
            }
        }
    }
    fn unregister(&mut self, session_id: &str, subject: &str) {
        if let Some(queue) = self.by_subject.get_mut(subject) {
            if let Some(position) = queue.iter().position(|id| id == session_id) {
                queue.remove(position);
            }
        }
    }
 /// Validates and refreshes idle TTL, or rejects expired/revoked sessions.
 ///
 /// # Errors
 ///
 /// Returns [`AccessFailure::Unauthorized`] or [`AccessFailure::TokenExpired`].
    pub fn touch(&mut self, session_id: &str, now_secs: u64) -> Result<SessionRecord, AccessFailure> {
        let expired = {
            let rec = self.sessions.get(session_id).ok_or(AccessFailure::Unauthorized)?;
            now_secs >= rec.abs_expires_at || now_secs >= rec.idle_expires_at
        };
        if expired {
            self.sessions.remove(session_id);
            return Err(AccessFailure::TokenExpired);
        }
        let subject = {
            let rec = self.sessions.get(session_id).ok_or(AccessFailure::Unauthorized)?;
            rec.subject.clone()
        };
        let rec = self.sessions.get_mut(session_id).ok_or(AccessFailure::Unauthorized)?;
        rec.idle_expires_at = now_secs.saturating_add(self.idle_ttl_secs);
        let clone = rec.clone();
        self.promote(session_id, &subject);
        Ok(clone)
    }
 /// Rotates `old_id` to `new_id` (mitigating session fixation).
 ///
 /// # Errors
 ///
 /// Returns [`AccessFailure::Unauthorized`] if `old_id` does not exist.
    pub fn rotate(&mut self, old_id: &str, new_id: impl Into<String>, now_secs: u64) -> Result<(), AccessFailure> {
        let mut rec = self.sessions.remove(old_id).ok_or(AccessFailure::Unauthorized)?;
        if now_secs >= rec.abs_expires_at || now_secs >= rec.idle_expires_at {
            return Err(AccessFailure::TokenExpired);
        }
        let subject = rec.subject.clone();
        self.unregister(old_id, &subject);
        rec.idle_expires_at = now_secs.saturating_add(self.idle_ttl_secs);
        let new_id = new_id.into();
        self.sessions.insert(new_id.clone(), rec);
        self.register(&new_id, &subject);
        Ok(())
    }
 /// Revokes a session immediately.
    pub fn revoke(&mut self, session_id: &str) {
        if let Some(rec) = self.sessions.remove(session_id) {
            self.unregister(session_id, &rec.subject);
        }
    }
}
impl SessionVaultPort for VolatileSessionStore {
    fn save(&mut self, session_id: &str, subject: &str, now_secs: u64) {
        if let Some(existing) = self.sessions.get(session_id) {
            let old_subject = existing.subject.clone();
            self.unregister(session_id, &old_subject);
        }
        self.insert_record(String::from(session_id), String::from(subject), now_secs);
        self.register(session_id, subject);
    }
    fn remove(&mut self, session_id: &str) -> Option<SessionRecord> {
        let rec = self.sessions.remove(session_id)?;
        self.unregister(session_id, &rec.subject);
        Some(rec)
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
 /// Creates a [`TotpVerifier`].
    pub fn new(secret: impl Into<Vec<u8>>) -> Self {
        Self {
            secret: secret.into(),
            last_accepted_step: None,
        }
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
/// Role hierarchy with cycle detection, wildcard permission matching, and expirable/pending grants.
#[derive(Debug, Clone, Default)]
pub struct RoleHierarchy {
    edges: BTreeMap<String, Vec<String>>,
    grants: BTreeMap<String, Vec<String>>,
    pending_roles: BTreeMap<String, u64>,
    expiring_roles: BTreeMap<String, u64>,
}
impl RoleHierarchy {
 /// Creates an empty [`RoleHierarchy`].
    pub const fn new() -> Self {
        Self {
            edges: BTreeMap::new(),
            grants: BTreeMap::new(),
            pending_roles: BTreeMap::new(),
            expiring_roles: BTreeMap::new(),
        }
    }
 /// Adds an inheritance edge (`role` inherits `parent`), rejecting cycles.
 ///
 /// # Errors
 ///
 /// Returns [`AccessFailure::RoleCycleDetected`] if the edge introduces a cycle.
    pub fn add_inheritance(&mut self, role: &str, parent: &str) -> Result<(), AccessFailure> {
        if role == parent || self.reachable(parent, role) {
            return Err(AccessFailure::RoleCycleDetected);
        }
        self.edges
            .entry(String::from(role))
            .or_default()
            .push(String::from(parent));
        Ok(())
    }
 /// Grants a permission pattern (e.g. `"orders:*"`) to `role`.
    pub fn grant(&mut self, role: &str, permission: &str) {
        self.grants
            .entry(String::from(role))
            .or_default()
            .push(String::from(permission));
    }
 /// Marks `role` as pending until `active_from_secs`.
    pub fn set_pending_until(&mut self, role: &str, active_from_secs: u64) {
        self.pending_roles.insert(String::from(role), active_from_secs);
    }
 /// Marks `role` as expiring at `expires_at_secs`.
    pub fn set_expires_at(&mut self, role: &str, expires_at_secs: u64) {
        self.expiring_roles.insert(String::from(role), expires_at_secs);
    }
 /// Checks whether `role` grants `required` permission at `now_secs`.
    pub fn is_allowed(&self, role: &str, required: &str, now_secs: u64) -> bool {
        let mut stack = alloc::vec![String::from(role)];
        let mut visited = BTreeSet::new();
        while let Some(cur) = stack.pop() {
            if !visited.insert(cur.clone()) {
                continue;
            }
            if let Some(&from) = self.pending_roles.get(&cur)
                && now_secs < from
            {
                continue;
            }
            if let Some(&exp) = self.expiring_roles.get(&cur)
                && now_secs >= exp
            {
                continue;
            }
            if let Some(perms) = self.grants.get(&cur)
                && perms.iter().any(|p| wildcard_match(p, required))
            {
                return true;
            }
            if let Some(parents) = self.edges.get(&cur) {
                for p in parents {
                    stack.push(p.clone());
                }
            }
        }
        false
    }
    fn reachable(&self, start: &str, target: &str) -> bool {
        let mut stack = alloc::vec![String::from(start)];
        let mut visited = BTreeSet::new();
        while let Some(cur) = stack.pop() {
            if cur == target {
                return true;
            }
            if !visited.insert(cur.clone()) {
                continue;
            }
            if let Some(parents) = self.edges.get(&cur) {
                for p in parents {
                    stack.push(p.clone());
                }
            }
        }
        false
    }
}
fn wildcard_match(pattern: &str, required: &str) -> bool {
    if pattern == "*" || pattern == required {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        return required.starts_with(prefix);
    }
    false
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
