//! Authentication hook contract for the pipeline auth stage.

use std::collections::BTreeMap;

use orion_contracts::{DomainError, ErrorKind};

use super::identity::AuthIdentity;

/// Authentication hook used by stage 3.
pub trait AuthHook: Send + Sync {
    /// Resolves a subject from headers, returning `None` for public calls.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when credentials are present but invalid.
    fn authenticate(
        &self,
        headers: &BTreeMap<String, String>,
    ) -> Result<Option<String>, DomainError>;
    /// Resolves full identity metadata (subject, optional tenant, assigned roles).
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when credentials are present but invalid.
    fn authenticate_identity(
        &self,
        headers: &BTreeMap<String, String>,
    ) -> Result<Option<AuthIdentity>, DomainError> {
        self.authenticate(headers).map(|opt| opt.map(AuthIdentity::new))
    }
    /// Verifies a fresh MFA step-up token for an authenticated subject.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`Forbidden`) when step-up is unavailable.
    fn require_mfa_step_up(
        &self,
        _headers: &BTreeMap<String, String>,
        _subject: &str,
        _now_unix: u64,
        _max_age_secs: u64,
    ) -> Result<(), DomainError> {
        Err(DomainError::new(ErrorKind::Forbidden, "AUTH_MFA_UNSUPPORTED", "step-up unavailable"))
    }
}
