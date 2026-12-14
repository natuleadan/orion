//! Typed authenticated principal carried on [`crate::CallContext`].
//!
//! Provides structured access to the authenticated subject, roles, and
//! claims without requiring consumers to re-parse raw tokens in handlers.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

/// Authenticated identity with subject, roles, and string claims.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthPrincipal {
    subject: String,
    roles: Vec<String>,
    claims: BTreeMap<String, String>,
}

impl AuthPrincipal {
    /// Creates a principal for `subject` with empty roles and claims.
    #[must_use]
    pub fn new(subject: impl Into<String>) -> Self {
        Self {
            subject: subject.into(),
            roles: Vec::new(),
            claims: BTreeMap::new(),
        }
    }

    /// Replaces the principal's role list.
    #[must_use]
    pub fn with_roles(mut self, roles: impl Into<Vec<String>>) -> Self {
        self.roles = roles.into();
        self
    }

    /// Inserts or updates one string claim on this principal.
    #[must_use]
    pub fn with_claim(
        mut self,
        key: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        self.claims.insert(key.into(), value.into());
        self
    }

    /// Replaces the full claims map on this principal.
    #[must_use]
    pub fn with_claims(mut self, claims: BTreeMap<String, String>) -> Self {
        self.claims = claims;
        self
    }

    /// Returns the authenticated subject identifier.
    #[must_use]
    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// Returns the assigned roles.
    #[must_use]
    pub fn roles(&self) -> &[String] {
        &self.roles
    }

    /// Returns `true` when `role` is present (ASCII case-insensitive).
    #[must_use]
    pub fn has_role(&self, role: &str) -> bool {
        self.roles.iter().any(|item| item.eq_ignore_ascii_case(role))
    }

    /// Returns the value of claim `key`, if present.
    #[must_use]
    pub fn claim(&self, key: &str) -> Option<&str> {
        self.claims.get(key).map(String::as_str)
    }

    /// Returns all string claims associated with this principal.
    #[must_use]
    pub const fn claims(&self) -> &BTreeMap<String, String> {
        &self.claims
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::String;
    use alloc::vec;

    use super::AuthPrincipal;

    #[test]
    fn principal_exposes_subject_roles_and_claims() {
        let principal = AuthPrincipal::new("user-42")
            .with_roles(vec![String::from("Admin"), String::from("Auditor")])
            .with_claim("org", "acme");
        assert_eq!(principal.subject(), "user-42");
        assert!(principal.has_role("admin"));
        assert!(!principal.has_role("guest"));
        assert_eq!(principal.claim("org"), Some("acme"));
        assert_eq!(principal.claim("missing"), None);
    }
}
