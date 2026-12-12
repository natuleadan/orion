//! Asymmetric bearer verification wired into [`AuthRouter`].

use alloc::sync::Arc;

use orion_codec::{JsonValue, parse_json};

use crate::asymmetric_jwt::AsymmetricBearerVerifier;
use crate::error::AccessFailure;
use crate::jwt::b64url_decode;
use crate::router::{AuthPrincipal, AuthRouter, CredentialSource};

/// Returns `true` when the unverified header names `RS256`, `ES256`, or `EdDSA`.
fn declares_asymmetric_alg(token: &str) -> bool {
    let Some(header) = token.split('.').next() else {
        return false;
    };
    let Ok(bytes) = b64url_decode(header) else {
        return false;
    };
    let Ok(text) = core::str::from_utf8(&bytes) else {
        return false;
    };
    let Ok(JsonValue::Object(map)) = parse_json(text) else {
        return false;
    };
    matches!(
        map.get("alg"),
        Some(JsonValue::String(alg)) if matches!(alg.as_str(), "RS256" | "ES256" | "EdDSA")
    )
}

impl AuthRouter {
    /// Plugs an asymmetric (`RS256`/`ES256`/`EdDSA`) bearer verifier into the router.
    ///
    /// Bearer tokens declaring such an algorithm are verified only by this
    /// verifier; without one they fail closed. `HS*` tokens keep using the
    /// configured [`crate::TokenIssuer`].
    #[must_use]
    pub fn with_asymmetric_verifier(mut self, verifier: Arc<dyn AsymmetricBearerVerifier>) -> Self {
        self.asymmetric = Some(verifier);
        self
    }

    /// Evaluates `jwt` when it declares an asymmetric algorithm; `None` otherwise.
    pub(crate) fn authenticate_asymmetric(
        &self,
        jwt: &str,
        now_unix: u64,
    ) -> Option<Result<AuthPrincipal, AccessFailure>> {
        if !declares_asymmetric_alg(jwt) {
            return None;
        }
        let verified = match &self.asymmetric {
            Some(verifier) => verifier.verify_bearer(jwt, now_unix),
            None => Err(AccessFailure::Unauthorized),
        };
        Some(verified.and_then(|claims| {
            if self.tokens_valid_after.get(&claims.sub).is_some_and(|floor| claims.iat < *floor) {
                return Err(AccessFailure::TokenExpired);
            }
            Ok(AuthPrincipal {
                subject_id: claims.sub,
                tenant_id: claims.tenant_id,
                roles: claims.roles,
                source: CredentialSource::Bearer,
                requires_csrf: false,
            })
        }))
    }
}
