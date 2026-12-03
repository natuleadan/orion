//! Dual-rotation static credentials with per-credential grace windows.
//!
//! Each key carries an optional `grace_until`: during rotation the old and
//! replacement secrets overlap, and revocation removes one credential only.

use alloc::string::String;

/// Static credential bound to a subject with an optional grace deadline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KeyRecord {
    subject: String,
    grace_until: Option<u64>,
}

impl KeyRecord {
    /// Binds `subject` to a credential without expiry.
    pub(crate) fn new(subject: impl Into<String>) -> Self {
        Self {
            subject: subject.into(),
            grace_until: None,
        }
    }
    /// Binds `subject` to a rotation credential valid while `now <= grace_until`.
    pub(crate) fn with_grace(subject: impl Into<String>, grace_until: u64) -> Self {
        Self {
            subject: subject.into(),
            grace_until: Some(grace_until),
        }
    }
    /// Returns the bound subject.
    pub(crate) fn subject(&self) -> &str {
        &self.subject
    }
    /// Returns `true` while the credential is live at `now`.
    pub(crate) fn is_live(&self, now: u64) -> bool {
        self.grace_until.is_none_or(|until| now <= until)
    }
}
