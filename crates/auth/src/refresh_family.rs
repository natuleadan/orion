//! Refresh token family tracking with reuse revocation.

use alloc::collections::BTreeMap;
use alloc::string::String;
use orion_crypto::ct_eq;

use crate::error::AccessFailure;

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

    /// Removes revoked families and returns how many were dropped.
    pub fn prune_revoked(&mut self) -> usize {
        let before = self.families.len();
        self.families.retain(|_, state| !state.revoked);
        before.saturating_sub(self.families.len())
    }

    /// Returns whether `family_id` is currently tracked.
    #[must_use]
    pub fn contains_family(&self, family_id: &str) -> bool {
        self.families.contains_key(family_id)
    }

    /// Returns how many families are tracked.
    #[must_use]
    pub fn tracked(&self) -> usize {
        self.families.len()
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
