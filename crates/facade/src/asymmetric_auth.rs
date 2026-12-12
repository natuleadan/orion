//! Crypto adapters closing the asymmetric JWT chain: the linked TLS provider
//! verifies `RS256`/`ES256`/`EdDSA` signatures and a shared verifier plugs
//! into [`orion_auth::AuthRouter`].

use std::sync::{Mutex, PoisonError};

use orion_auth::{
    AsymmetricBearerVerifier, AsymmetricJwtVerifier, AccessFailure, JwksProvider,
    JwksSignatureVerifier, TokenClaims,
};
use orion_transport_rest::{JwsAsymmetricAlg, verify_jws_signature};

/// [`JwksSignatureVerifier`] backed by the crypto provider linked for TLS.
///
/// Expects the key encodings produced by
/// [`RemoteJwksProvider`](crate::RemoteJwksProvider): PKCS#1 DER (`RS256`),
/// SEC1 uncompressed point (`ES256`) and raw key bytes (`EdDSA`).
#[derive(Debug, Default, Clone, Copy)]
pub struct CryptoJwksVerifier;

impl JwksSignatureVerifier for CryptoJwksVerifier {
    fn verify_jws(
        &self,
        alg: &str,
        key: &[u8],
        signing_input: &[u8],
        signature: &[u8],
    ) -> Result<(), AccessFailure> {
        let alg = match alg {
            "RS256" => JwsAsymmetricAlg::Rs256,
            "ES256" => JwsAsymmetricAlg::Es256,
            "EdDSA" => JwsAsymmetricAlg::EdDsa,
            _ => return Err(AccessFailure::TokenAlgorithmRejected),
        };
        verify_jws_signature(alg, key, signing_input, signature).map_err(|_e| AccessFailure::SignatureMismatch)
    }
}

/// Thread-safe [`AsymmetricBearerVerifier`] over an [`AsymmetricJwtVerifier`].
///
/// The JWKS cache is stateful, so the wrapped verifier sits behind a mutex.
pub struct SharedAsymmetricVerifier<P, V> {
    inner: Mutex<AsymmetricJwtVerifier<P, V>>,
}

impl<P, V> std::fmt::Debug for SharedAsymmetricVerifier<P, V> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SharedAsymmetricVerifier").finish_non_exhaustive()
    }
}

impl<P, V> SharedAsymmetricVerifier<P, V> {
    /// Wraps `verifier` for shared use by an [`orion_auth::AuthRouter`].
    #[must_use]
    pub const fn new(verifier: AsymmetricJwtVerifier<P, V>) -> Self {
        Self { inner: Mutex::new(verifier) }
    }
}

impl<P, V> AsymmetricBearerVerifier for SharedAsymmetricVerifier<P, V>
where
    P: JwksProvider,
    V: JwksSignatureVerifier,
{
    fn verify_bearer(&self, token: &str, now_secs: u64) -> Result<TokenClaims, AccessFailure> {
        let mut verifier = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        verifier.verify(token, "access", now_secs)
    }
}
