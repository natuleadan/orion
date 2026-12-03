//! Dedicated MFA step-up verification for already authenticated subjects.
//!
//! A step-up token carries `purpose = "mfa"` and a fresh `auth_time`; the
//! guard binds it to the authenticated subject and fails closed.

use crate::error::AccessFailure;
use crate::jwt::require_mfa_verified;
use crate::router::AuthRouter;

impl AuthRouter {
    /// Verifies a fresh MFA step-up token bound to `subject`.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_auth::{AuthRouter, CredentialSource, TokenIssuer};
    ///
    /// let issuer = TokenIssuer::new("kid-1", b"signing-secret".to_vec());
    /// let router = AuthRouter::new(vec![CredentialSource::Bearer]).with_issuer(issuer);
    /// assert!(router.require_mfa_step_up(None, "user-1", 1_100, 300).is_err());
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`AccessFailure::Forbidden`] when the token, issuer or subject
    /// binding is missing or mismatched, [`AccessFailure::TokenExpired`] when the
    /// subject's tokens were revoked after issuance, and the errors of JWT
    /// verification and freshness checking otherwise.
    pub fn require_mfa_step_up(
        &self,
        step_up: Option<&str>,
        subject: &str,
        now_unix: u64,
        max_age_secs: u64,
    ) -> Result<(), AccessFailure> {
        let token = step_up.ok_or(AccessFailure::Forbidden)?;
        let (issuer, revocation_floors) = self.step_up_context();
        let issuer = issuer.ok_or(AccessFailure::Forbidden)?;
        let claims = issuer.verify(token, "mfa", now_unix)?;
        if let Some(&min_iat) = revocation_floors.get(&claims.sub)
            && claims.iat < min_iat
        {
            return Err(AccessFailure::TokenExpired);
        }
        require_mfa_verified(&claims, now_unix, max_age_secs)?;
        if claims.sub != subject {
            return Err(AccessFailure::Forbidden);
        }
        Ok(())
    }
}
