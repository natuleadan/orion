//! Opaque bearer introspection wired into [`AuthRouter`].

use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::error::AccessFailure;
use crate::introspection::OAuthIntrospector;
use crate::router::{AuthPrincipal, AuthRouter, CredentialSource};
use crate::token_shape::looks_like_jwt;

impl AuthRouter {
    /// Plugs an RFC 7662 introspector used only for opaque bearer tokens.
    ///
    /// Precedence is fixed: asymmetric algorithms are verified by the
    /// asymmetric verifier, JWT-shaped `HS*` tokens by the configured
    /// [`crate::TokenIssuer`], and only opaque bearers reach the
    /// introspector. A signature failure never falls back to introspection.
    /// `tokens_valid_after` floors apply only to locally verified JWTs.
    #[must_use]
    pub fn with_introspector(mut self, introspector: Arc<dyn OAuthIntrospector>) -> Self {
        self.introspector = Some(introspector);
        self
    }

    /// Evaluates an opaque bearer token when an introspector is configured.
    ///
    /// Returns `None` for JWT-shaped tokens (handled by the local issuer)
    /// and when no introspector is configured. An active answer must carry
    /// a non-empty subject and an expiration strictly after `now_unix`.
    pub(crate) fn authenticate_opaque_bearer(
        &self,
        token: &str,
        now_unix: u64,
    ) -> Option<Result<AuthPrincipal, AccessFailure>> {
        if looks_like_jwt(token) {
            return None;
        }
        let introspector = self.introspector.as_ref()?;
        let now_ms = now_unix.saturating_mul(1_000);
        let Ok(answer) = introspector.introspect(token, now_ms) else {
            return Some(Err(AccessFailure::Unauthorized));
        };
        if !answer.active || answer.expires_at_ms <= now_ms || answer.sub.is_empty() {
            return Some(Err(AccessFailure::Unauthorized));
        }
        Some(Ok(AuthPrincipal {
            subject_id: answer.sub,
            tenant_id: None,
            roles: Vec::new(),
            source: CredentialSource::Bearer,
            requires_csrf: false,
        }))
    }
}
