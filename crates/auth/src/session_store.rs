//! In-memory session store with TTL renewal, rotation, and bounded capacity.
//!
//! [`VolatileSessionStore`] enforces idle/absolute TTL, per-subject and global
//! LRU caps, a per-record byte budget, and an injectable clock source.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use orion_crypto::ct_eq;

use crate::error::AccessFailure;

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

impl SessionRecord {
 /// Estimates the stored footprint: subject bytes plus two timestamps.
    pub fn stored_bytes(&self) -> usize {
        self.subject.len().saturating_add(16)
    }
}
/// Storage port for sessions, including upsert and destructive read.
pub trait SessionVaultPort {
    /// Inserts or replaces a session for `subject`, enforcing store budgets.
    ///
    /// # Errors
    ///
    /// Returns [`AccessFailure::InvalidInput`] when the record exceeds the byte budget.
    fn save(&mut self, session_id: &str, subject: &str, now_secs: u64) -> Result<(), AccessFailure>;
    /// Removes and returns a session without validating its TTL.
    fn remove(&mut self, session_id: &str) -> Option<SessionRecord>;
}
/// In-memory session store with idle/absolute TTL, rotation, LRU and flash reads.
#[derive(Debug, Clone)]
pub struct VolatileSessionStore {
    idle_ttl_secs: u64,
    abs_ttl_secs: u64,
    max_per_subject: usize,
    max_entries: usize,
    max_record_bytes: usize,
    clock: Option<fn() -> u64>,
    sessions: BTreeMap<String, SessionRecord>,
    by_subject: BTreeMap<String, VecDeque<String>>,
    order: VecDeque<String>,
}
impl VolatileSessionStore {
 /// Creates an [`VolatileSessionStore`].
    pub const fn new(idle_ttl_secs: u64, abs_ttl_secs: u64) -> Self {
        Self {
            idle_ttl_secs,
            abs_ttl_secs,
            max_per_subject: 0,
            max_entries: 0,
            max_record_bytes: 0,
            clock: None,
            sessions: BTreeMap::new(),
            by_subject: BTreeMap::new(),
            order: VecDeque::new(),
        }
    }
 /// Caps concurrent sessions per subject with least-recently-used eviction.
 #[must_use]
    pub const fn with_max_sessions_per_subject(mut self, max: usize) -> Self {
        self.max_per_subject = max;
        self
    }
 /// Caps total sessions with global least-recently-used eviction (`0` = unbounded).
 #[must_use]
    pub const fn with_max_entries(mut self, max: usize) -> Self {
        self.max_entries = max;
        self
    }
 /// Caps the per-record byte budget (`0` = unbounded); oversized saves fail.
 #[must_use]
    pub const fn with_max_record_bytes(mut self, max: usize) -> Self {
        self.max_record_bytes = max;
        self
    }
 /// Injects the millisecond clock used by the `*_now` helpers.
 #[must_use]
    pub const fn with_clock_source(mut self, source: fn() -> u64) -> Self {
        self.clock = Some(source);
        self
    }
 /// Returns the injected clock time in seconds, if configured.
    pub fn clock_secs(&self) -> Option<u64> {
        self.clock.map(|source| source() / 1_000)
    }
 /// Inserts a fresh session identifier for `subject`, enforcing store budgets.
 ///
 /// # Errors
 ///
 /// Returns [`AccessFailure::InvalidInput`] when the record exceeds the byte budget.
    pub fn create(
        &mut self,
        session_id: impl Into<String>,
        subject: impl Into<String>,
        now_secs: u64,
    ) -> Result<(), AccessFailure> {
        let session_id = session_id.into();
        let subject = subject.into();
        self.check_record(&subject)?;
        self.insert_record(session_id.clone(), subject.clone(), now_secs);
        self.register(&session_id, &subject);
        Ok(())
    }
 /// Inserts a fresh session using the injected clock.
 ///
 /// # Errors
 ///
 /// Returns [`AccessFailure::InvalidInput`] without a clock source or over budget.
    pub fn create_now(
        &mut self,
        session_id: impl Into<String>,
        subject: impl Into<String>,
    ) -> Result<(), AccessFailure> {
        let Some(now_secs) = self.clock_secs() else {
            return Err(AccessFailure::InvalidInput);
        };
        self.create(session_id, subject, now_secs)
    }
 /// Renews idle TTL using the injected clock.
 ///
 /// # Errors
 ///
 /// Returns [`AccessFailure::InvalidInput`] without a clock source, else the `touch` result.
    pub fn touch_now(&mut self, session_id: &str) -> Result<SessionRecord, AccessFailure> {
        let Some(now_secs) = self.clock_secs() else {
            return Err(AccessFailure::InvalidInput);
        };
        self.touch(session_id, now_secs)
    }
    fn check_record(&self, subject: &str) -> Result<(), AccessFailure> {
        if self.max_record_bytes > 0
            && subject.len().saturating_add(16) > self.max_record_bytes
        {
            return Err(AccessFailure::InvalidInput);
        }
        Ok(())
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
                self.drop_from_order(&evicted);
            }
        }
        if let Some(position) = self.order.iter().position(|id| id == session_id) {
            self.order.remove(position);
        }
        self.order.push_back(String::from(session_id));
        while self.max_entries > 0 && self.sessions.len() > self.max_entries {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            if let Some(rec) = self.sessions.remove(&oldest) {
                self.unregister(&oldest, &rec.subject);
            }
        }
    }
    fn drop_from_order(&mut self, session_id: &str) {
        if let Some(position) = self.order.iter().position(|id| id == session_id) {
            self.order.remove(position);
        }
    }
    fn promote(&mut self, session_id: &str, subject: &str) {
        if let Some(queue) = self.by_subject.get_mut(subject) {
            if let Some(position) = queue.iter().position(|id| id == session_id) {
                let id = queue.remove(position).expect("position exists");
                queue.push_back(id);
            }
        }
        self.drop_from_order(session_id);
        self.order.push_back(String::from(session_id));
    }
    fn unregister(&mut self, session_id: &str, subject: &str) {
        if let Some(queue) = self.by_subject.get_mut(subject) {
            if let Some(position) = queue.iter().position(|id| id == session_id) {
                queue.remove(position);
            }
        }
        self.drop_from_order(session_id);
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
    fn save(&mut self, session_id: &str, subject: &str, now_secs: u64) -> Result<(), AccessFailure> {
        if let Some(existing) = self.sessions.get(session_id) {
            let old_subject = existing.subject.clone();
            self.unregister(session_id, &old_subject);
        }
        self.check_record(subject)?;
        self.insert_record(String::from(session_id), String::from(subject), now_secs);
        self.register(session_id, subject);
        Ok(())
    }
    fn remove(&mut self, session_id: &str) -> Option<SessionRecord> {
        let rec = self.sessions.remove(session_id)?;
        self.unregister(session_id, &rec.subject);
        Some(rec)
    }
}

impl VolatileSessionStore {
 /// Upserts a session using the injected clock.
 ///
 /// # Errors
 ///
 /// Returns [`AccessFailure::InvalidInput`] without a clock source or over budget.
    pub fn save_now(&mut self, session_id: &str, subject: &str) -> Result<(), AccessFailure> {
        let Some(now_secs) = self.clock_secs() else {
            return Err(AccessFailure::InvalidInput);
        };
        SessionVaultPort::save(self, session_id, subject, now_secs)
    }
}

/// Refresh token family tracker revoking the entire family on reuse detection.
#[derive(Debug, Default, Clone)]
pub struct RefreshFamilyStore {
    families: BTreeMap<String, RefreshFamilyState>,
}

#[derive(Debug, Clone)]
struct RefreshFamilyState {
    subject_id: String,
    active_jti: String,
    revoked: bool,
}

impl RefreshFamilyStore {
 /// Creates a new refresh token family.
    pub fn create_family(&mut self, family_id: impl Into<String>, subject_id: impl Into<String>, jti: impl Into<String>) {
        self.families.insert(
            family_id.into(),
            RefreshFamilyState {
                subject_id: subject_id.into(),
                active_jti: jti.into(),
                revoked: false,
            },
        );
    }

 /// Rotates `presented_jti` to `next_jti`, revoking the whole family if reuse is detected.
 ///
 /// # Errors
 ///
 /// Returns [`AccessFailure::ReplayDetected`] if the token was already rotated or the family is revoked.
    pub fn rotate(
        &mut self,
        family_id: &str,
        presented_jti: &str,
        next_jti: impl Into<String>,
    ) -> Result<String, AccessFailure> {
        let Some(state) = self.families.get_mut(family_id) else {
            return Err(AccessFailure::Unauthorized);
        };
        if state.revoked || !ct_eq(state.active_jti.as_bytes(), presented_jti.as_bytes()) {
            state.revoked = true;
            return Err(AccessFailure::ReplayDetected);
        }
        state.active_jti = next_jti.into();
        Ok(state.subject_id.clone())
    }
}
