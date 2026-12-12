//! Dual-rotation static credentials with per-credential grace windows.
//!
//! Each key carries an optional `grace_until`: during rotation the old and
//! replacement secrets overlap, and revocation removes one credential only.

use alloc::string::String;
use alloc::vec::Vec;

use crate::error::AccessFailure;
use crate::router::{AuthRouter, secret_digest};

/// Static credential bound to a subject with an optional grace deadline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KeyRecord {
    subject: String,
    tenant_id: Option<String>,
    roles: Vec<String>,
    grace_until: Option<u64>,
}

impl KeyRecord {
    /// Binds `subject` to a credential without expiry.
    pub(crate) fn new(subject: impl Into<String>) -> Self {
        Self {
            subject: subject.into(),
            tenant_id: None,
            roles: Vec::new(),
            grace_until: None,
        }
    }
    /// Binds `subject`, optional tenant, and roles to a static credential.
    pub(crate) fn with_claims(
        subject: impl Into<String>,
        tenant_id: Option<String>,
        roles: Vec<String>,
    ) -> Self {
        Self {
            subject: subject.into(),
            tenant_id,
            roles,
            grace_until: None,
        }
    }
    /// Binds `subject` to a rotation credential valid while `now <= grace_until`.
    pub(crate) fn with_grace(subject: impl Into<String>, grace_until: u64) -> Self {
        Self {
            subject: subject.into(),
            tenant_id: None,
            roles: Vec::new(),
            grace_until: Some(grace_until),
        }
    }
    /// Returns the bound subject.
    pub(crate) fn subject(&self) -> &str {
        &self.subject
    }
    /// Returns the bound tenant identifier, if any.
    pub(crate) fn tenant_id(&self) -> Option<&str> {
        self.tenant_id.as_deref()
    }
    /// Returns the roles assigned to this credential.
    pub(crate) fn roles(&self) -> &[String] {
        &self.roles
    }
    /// Returns `true` while the credential is live at `now`.
    pub(crate) fn is_live(&self, now: u64) -> bool {
        self.grace_until.is_none_or(|until| now <= until)
    }
}

impl AuthRouter {
    /// Registers a non-empty API key bound to a subject.
    ///
    /// # Errors
    ///
    /// Returns [`AccessFailure::Unauthorized`] if `key` is empty.
    pub fn add_api_key(&mut self, key: impl Into<String>, subject: impl Into<String>) -> Result<(), AccessFailure> {
        let k = key.into();
        if k.is_empty() {
            return Err(AccessFailure::Unauthorized);
        }
        self.api_keys.insert(secret_digest(&k), KeyRecord::new(subject.into()));
        Ok(())
    }

    /// Registers a rotation API key valid while `now <= grace_until`.
    ///
    /// # Errors
    ///
    /// Returns [`AccessFailure::Unauthorized`] if `key` is empty.
    pub fn add_api_key_with_grace(
        &mut self,
        key: impl Into<String>,
        subject: impl Into<String>,
        grace_until: u64,
    ) -> Result<(), AccessFailure> {
        let k = key.into();
        if k.is_empty() {
            return Err(AccessFailure::Unauthorized);
        }
        self.api_keys.insert(secret_digest(&k), KeyRecord::with_grace(subject.into(), grace_until));
        Ok(())
    }

    /// Revokes one API key, leaving all others untouched.
    pub fn revoke_api_key(&mut self, key: &str) -> bool {
        self.api_keys.remove(&secret_digest(key)).is_some()
    }

    /// Registers an API key bound to a subject, optional tenant, and role list.
    ///
    /// # Errors
    ///
    /// Returns [`AccessFailure::Unauthorized`] if `key` is empty.
    pub fn add_api_key_with_claims(
        &mut self,
        key: impl Into<String>,
        subject: impl Into<String>,
        tenant_id: Option<String>,
        roles: Vec<String>,
    ) -> Result<(), AccessFailure> {
        let k = key.into();
        if k.is_empty() {
            return Err(AccessFailure::Unauthorized);
        }
        self.api_keys
            .insert(secret_digest(&k), KeyRecord::with_claims(subject, tenant_id, roles));
        Ok(())
    }
}
