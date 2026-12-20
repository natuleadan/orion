//! Builder setters for auth, Basic realm, CSRF signing and gzip threshold.

use std::sync::Arc;

use super::AppBuilder;

impl AppBuilder {
    /// Selects which scheme finish sites challenge with on 401 responses
    /// (see `AuthChallengeMode`). The realm comes from the installed auth
    /// router or `with_basic_realm` and is revalidated at emission.
    #[must_use]
    pub fn with_auth_challenge_mode(
        mut self,
        mode: crate::route_policies::AuthChallengeMode,
    ) -> Self {
        self.auth_challenge_mode = mode;
        self
    }

    /// Selects request-id derivation at ingress (see `RequestIdMode`).
    #[must_use]
    pub fn with_request_id_mode(
        mut self,
        mode: crate::route_policies::RequestIdMode,
    ) -> Self {
        self.request_id_mode = mode;
        self
    }

    /// Registers the auth router enforced before format dispatch.
    #[cfg(feature = "auth")]
    #[must_use]
    pub fn with_auth_router(mut self, auth: Arc<orion_auth::AuthRouter>) -> Self {
        if self.basic_realm.is_none() {
            self.basic_realm = Some(String::from(auth.basic_realm()));
        }
        self.auth = Some(auth);
        self
    }

    /// Overrides the Basic realm emitted on 401 challenges for Basic routes.
    ///
    /// Values that cannot be emitted safely (empty, quotes, controls) are
    /// ignored, keeping the previous realm.
    #[cfg(feature = "auth")]
    #[must_use]
    pub fn with_basic_realm(mut self, realm: &str) -> Self {
        if orion_auth::basic_challenge(realm).is_some() {
            self.basic_realm = Some(String::from(realm));
        }
        self
    }

    /// Installs the CSRF signing key: enables signed expiring tokens
    /// (see `orion_security::mint_signed_csrf_token`).
    #[must_use]
    pub const fn with_csrf_signing_key(mut self, key: [u8; 32]) -> Self {
        self.csrf_signing_key = Some(key);
        self
    }

    /// Sets the minimum response size worth gzipping (default 512 bytes).
    #[must_use]
    pub const fn with_gzip_threshold(mut self, bytes: usize) -> Self {
        self.gzip_threshold_bytes = Some(bytes);
        self
    }

}
