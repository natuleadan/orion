//! Cookie envelope sealing helpers for [`AuthRouter`].

use alloc::string::String;

use crate::jwt::b64url_encode;
use crate::router::AuthRouter;

impl AuthRouter {
 /// Seals `jwt` for `name` into a `v1.` transport envelope (for issuers/tests).
 ///
 /// Returns `None` without an envelope config or on seal failure.
 #[must_use]
    pub fn seal_cookie(&self, name: &str, jwt: &str, nonce: &[u8; 24]) -> Option<String> {
        let aead = self.cookie_aead.as_ref()?;
        let envelope = aead.cipher().seal_v1(nonce, name.as_bytes(), jwt.as_bytes()).ok()?;
        let mut out = String::from("v1.");
        out.push_str(&b64url_encode(&envelope));
        Some(out)
    }

    /// Seals `jwt` for `name` with a fresh nonce drawn from `entropy`.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_auth::{AuthRouter, CredentialSource};
    /// use orion_contracts::EntropySource;
    ///
    /// struct Fixed;
    /// impl EntropySource for Fixed {
    ///     fn fill_bytes(&mut self, dest: &mut [u8]) {
    ///         dest.fill(7);
    ///     }
    /// }
    ///
    /// let router = AuthRouter::new(vec![CredentialSource::Cookie])
    ///     .with_encrypted_cookies(1, [9u8; 32], &[]);
    /// let sealed = router.seal_cookie_with_entropy("session", "token", &mut Fixed);
    /// assert!(sealed.is_some_and(|value| value.starts_with("v1.")));
    /// ```
    #[must_use]
    pub fn seal_cookie_with_entropy(
        &self,
        name: &str,
        jwt: &str,
        entropy: &mut dyn orion_contracts::EntropySource,
    ) -> Option<String> {
        let mut nonce = [0u8; 24];
        entropy.fill_bytes(&mut nonce);
        self.seal_cookie(name, jwt, &nonce)
    }

}
