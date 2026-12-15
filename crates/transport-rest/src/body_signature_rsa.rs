//! RSA (`RS256`) [`BodySigner`](super::BodySigner) over consumer-supplied key material.
//!
//! Compiled only with the `tls` feature, where the JWS verifier lives.

use super::{BodySigner, valid_key_id};
use crate::RestError;

/// RSA (`RS256`) [`BodySigner`] over consumer-supplied key material.
///
/// Verification reuses the JWS verifier (PKCS#1 v1.5 signatures over the
/// canonical body bytes); signing requires the paired private key.
#[derive(Clone)]
pub struct RsaBodySigner {
    keys: std::collections::BTreeMap<String, RsaKeyEntry>,
}

#[derive(Clone)]
struct RsaKeyEntry {
    public_der: Vec<u8>,
    private_pkcs8: Option<Vec<u8>>,
}

impl std::fmt::Debug for RsaBodySigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let key_ids: Vec<&String> = self.keys.keys().collect();
        f.debug_struct("RsaBodySigner")
            .field("key_ids", &key_ids)
            .finish_non_exhaustive()
    }
}

impl RsaBodySigner {
    /// Creates a verify-only signer for `key_id` from a PKCS#1 public key (DER).
    ///
    /// # Errors
    ///
    /// Returns [`RestError::BadRequest`] for an invalid key id or empty key bytes.
    pub fn try_new(key_id: impl Into<String>, public_key_der: Vec<u8>) -> Result<Self, RestError> {
        let key_id = key_id.into();
        if !valid_key_id(&key_id) {
            return Err(RestError::BadRequest("invalid signing key id"));
        }
        if public_key_der.is_empty() {
            return Err(RestError::BadRequest("empty RSA public key"));
        }
        let mut signer = Self {
            keys: std::collections::BTreeMap::new(),
        };
        signer.keys.insert(
            key_id,
            RsaKeyEntry {
                public_der: public_key_der,
                private_pkcs8: None,
            },
        );
        Ok(signer)
    }

    /// Registers the private key for an existing `key_id`, enabling [`BodySigner::sign`].
    ///
    /// # Errors
    ///
    /// Returns [`RestError::BadRequest`] for an unknown key id or empty key bytes.
    pub fn with_signing_key(
        mut self,
        key_id: &str,
        private_pkcs8_der: Vec<u8>,
    ) -> Result<Self, RestError> {
        if private_pkcs8_der.is_empty() {
            return Err(RestError::BadRequest("empty RSA private key"));
        }
        let Some(entry) = self.keys.get_mut(key_id) else {
            return Err(RestError::BadRequest("unknown signing key"));
        };
        entry.private_pkcs8 = Some(private_pkcs8_der);
        Ok(self)
    }
}

impl BodySigner for RsaBodySigner {
    fn sign(&self, key_id: &str, canonical: &[u8]) -> Result<Vec<u8>, RestError> {
        let Some(entry) = self.keys.get(key_id) else {
            return Err(RestError::BadRequest("unknown signing key"));
        };
        let Some(private_pkcs8) = entry.private_pkcs8.as_ref() else {
            return Err(RestError::BadRequest("signing key is verify-only"));
        };
        crate::tls_client::sign_jws_pkcs8(crate::tls_client::JwsAsymmetricAlg::Rs256, private_pkcs8, canonical)
            .map_err(|_err| RestError::BadRequest("RSA signing failed"))
    }

    fn verify(&self, key_id: &str, canonical: &[u8], signature: &[u8]) -> Result<(), RestError> {
        let mismatch = || RestError::BadRequest("body signature mismatch");
        let Some(entry) = self.keys.get(key_id) else {
            return Err(mismatch());
        };
        crate::tls_client::verify_jws_signature(
            crate::tls_client::JwsAsymmetricAlg::Rs256,
            &entry.public_der,
            canonical,
            signature,
        )
        .map_err(|_err| mismatch())
    }
}
