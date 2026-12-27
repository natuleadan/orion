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

    /// Enables CSRF cookie issuance in `mode` at the builder level.
    ///
    /// Signed issuance is the default posture: building fails
    /// unless a signing key is configured with
    /// `with_csrf_signing_key` or unsigned tokens are chosen
    /// explicitly with `with_unsigned_csrf_tokens`.
    #[must_use]
    pub const fn with_csrf_cookie_issuance(mut self, mode: orion_security::CsrfCookieMode) -> Self {
        self.csrf_cookie_mode = Some(mode);
        self
    }

    /// Opts out of signed CSRF tokens explicitly.
    ///
    /// With this set, cookie issuance builds without a signing
    /// key and falls back to the unsigned double-submit path.
    /// Nothing is forced: the choice stays with the consumer.
    #[must_use]
    pub const fn with_unsigned_csrf_tokens(mut self) -> Self {
        self.csrf_unsigned_opt_out = true;
        self
    }

    /// Sets the signed CSRF token lifetime in seconds.
    #[must_use]
    pub const fn with_csrf_token_ttl(mut self, ttl_secs: u64) -> Self {
        self.csrf_token_ttl_secs = Some(ttl_secs);
        self
    }

    /// Sets the `SameSite` attribute for issued CSRF cookies (default `Strict`).
    #[must_use]
    pub const fn with_csrf_cookie_same_site(mut self, same_site: orion_security::CsrfSameSite) -> Self {
        self.csrf_same_site = Some(same_site);
        self
    }

    /// Shares one CSP nonce entropy source across every per-request pipeline.
    ///
    /// Required for routes opting into [`crate::route_policies::RoutePolicy::with_csp_nonce`];
    /// without it the static route CSP stays unchanged.
    #[must_use]
    pub fn with_csp_nonce_entropy(
        mut self,
        entropy: Box<dyn orion_contracts::EntropySource + Send>,
    ) -> Self {
        self.csp_nonce_entropy = Some(std::sync::Arc::new(std::sync::Mutex::new(entropy)));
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

    /// Sets extra `WWW-Authenticate` parameters emitted on 401
    /// responses (`error_description`, `error_uri`, `scope`);
    /// values containing quotes or controls are dropped whole.
    #[must_use]
    pub fn with_auth_challenge_extras(mut self, error_description: Option<&str>, error_uri: Option<&str>, scope: Option<&str>) -> Self {
        self.auth_challenge_extras.error_description = error_description.map(String::from);
        self.auth_challenge_extras.error_uri = error_uri.map(String::from);
        self.auth_challenge_extras.scope = scope.map(String::from);
        self
    }

    /// Adds further `WWW-Authenticate` schemes joined after the
    /// primary challenge on 401 responses; schemes that fail the
    /// shared challenge formatting are skipped at emission.
    #[must_use]
    pub fn with_auth_challenge_schemes(mut self, schemes: &[&str]) -> Self {
        self.auth_challenge_extras.additional_schemes = schemes.iter().map(|scheme| String::from(*scheme)).collect();
        self
    }

    /// Sets the minimum response size worth gzipping (default 512 bytes).
    #[must_use]
    pub const fn with_gzip_threshold(mut self, bytes: usize) -> Self {
        self.gzip_threshold_bytes = Some(bytes);
        self
    }

}
