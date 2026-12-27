//! Debug rendering for `AuthRouter` (counts only, never secrets).

use super::AuthRouter;

impl core::fmt::Debug for AuthRouter {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AuthRouter")
            .field("schemes", &self.order.len())
            .field("internal_tokens", &self.internal_tokens.len())
            .field("api_keys", &self.api_keys.len())
            .field("basic_users", &self.basic_users.len())
            .field("issuer_configured", &self.issuer.is_some())
            .field("encrypted_cookies", &self.cookie_aead.is_some())
            .field("peer_bound", &self.expected_peer.is_some())
            .field(
                "introspector_configured",
                &{
                    #[cfg(target_has_atomic = "ptr")]
                    {
                        self.introspector.is_some()
                    }
                    #[cfg(not(target_has_atomic = "ptr"))]
                    {
                        false
                    }
                },
            )
            .finish_non_exhaustive()
    }
}
