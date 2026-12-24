//! Proof Key for Code Exchange (PKCE) S256 helpers and OAuth
//! `state` comparison.
//!
//! Challenges are the base64url encoding of the SHA-256 digest of
//! the verifier, as the OAuth 2.0 PKCE specification requires.
//! Verifier and state checks compare in constant time over the
//! encoded bytes so a near-miss does not leak through timing.

use alloc::string::String;

use orion_crypto::{ct_eq, sha256};

use crate::b64url_encode;
use crate::error::AccessFailure;

/// Minimum accepted code-verifier length in characters.
const MIN_VERIFIER_LEN: usize = 43;
/// Maximum accepted code-verifier length in characters.
const MAX_VERIFIER_LEN: usize = 128;

/// Computes the S256 code challenge for `verifier`.
#[must_use]
pub fn pkce_s256_challenge(verifier: &str) -> String {
    b64url_encode(&sha256(verifier.as_bytes()))
}

/// Returns whether `verifier` produces `expected_challenge`.
#[must_use]
pub fn validate_pkce_s256(verifier: &str, expected_challenge: &str) -> bool {
    let computed = pkce_s256_challenge(verifier);
    computed.len() == expected_challenge.len() && ct_eq(computed.as_bytes(), expected_challenge.as_bytes())
}

/// Returns whether the presented OAuth `state` matches the expected one.
///
/// An empty expected value never validates, so an unset state
/// cannot accidentally accept every presented value.
#[must_use]
pub fn validate_oauth_state(expected: &str, presented: &str) -> bool {
    !expected.is_empty() && expected.len() == presented.len() && ct_eq(expected.as_bytes(), presented.as_bytes())
}

/// A PKCE verifier and the S256 challenge derived from it.
///
/// Debug output shows only the challenge; the verifier is
/// readable only through [`PkceChallenge::verifier`].
#[derive(Clone, PartialEq, Eq)]
pub struct PkceChallenge {
    verifier: String,
    challenge: String,
}

impl core::fmt::Debug for PkceChallenge {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.debug_struct("PkceChallenge").field("verifier", &"[REDACTED]").field("challenge", &self.challenge).finish()
    }
}

impl PkceChallenge {
    /// Creates a challenge pair from an existing verifier.
    ///
    /// # Errors
    ///
    /// Returns [`AccessFailure::InvalidInput`] when the verifier
    /// length is outside `43..=128` or it contains characters
    /// outside the unreserved set.
    pub fn from_verifier(verifier: &str) -> Result<Self, AccessFailure> {
        let valid_len = (MIN_VERIFIER_LEN..=MAX_VERIFIER_LEN).contains(&verifier.len());
        let valid_chars = verifier.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'));
        if !valid_len || !valid_chars {
            return Err(AccessFailure::InvalidInput);
        }
        Ok(Self { challenge: pkce_s256_challenge(verifier), verifier: String::from(verifier) })
    }

    /// Creates a challenge pair from 32 bytes of entropy.
    ///
    /// The verifier is the base64url encoding of the seed (43
    /// characters), which always satisfies the length rules.
    #[must_use]
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let verifier = b64url_encode(seed);
        Self { challenge: pkce_s256_challenge(&verifier), verifier }
    }

    /// Returns the S256 challenge to send to the authorization server.
    #[must_use]
    pub fn challenge(&self) -> &str {
        &self.challenge
    }

    /// Returns the verifier kept client-side for the token request.
    #[must_use]
    pub fn verifier(&self) -> &str {
        &self.verifier
    }

    /// Returns whether `presented` is this pair's verifier.
    #[must_use]
    pub fn verify(&self, presented: &str) -> bool {
        validate_pkce_s256(presented, &self.challenge)
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use super::{PkceChallenge, validate_oauth_state, validate_pkce_s256};

    #[test]
    fn s256_matches_the_specification_example() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let expected = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        let pair = PkceChallenge::from_verifier(verifier).expect("example verifier valid");
        assert_eq!(pair.challenge(), expected);
        assert!(pair.verify(verifier));
        assert!(validate_pkce_s256(verifier, expected));
        assert!(!validate_pkce_s256("tampered-verifier-tampered-verifier-xxx", expected));
        assert!(!pair.verify("tampered-verifier-tampered-verifier-xxx"));
    }

    #[test]
    fn verifier_rules_and_seed_generation() {
        assert!(PkceChallenge::from_verifier("too-short").is_err());
        assert!(PkceChallenge::from_verifier(&"a".repeat(129)).is_err());
        assert!(PkceChallenge::from_verifier(&format!("{}!", "a".repeat(43))).is_err());
        let pair = PkceChallenge::from_seed(&[7_u8; 32]);
        assert_eq!(pair.verifier().len(), 43);
        assert!(pair.verify(pair.verifier()));
    }

    #[test]
    fn state_validation_is_exact_and_nonempty() {
        assert!(validate_oauth_state("st-9", "st-9"));
        assert!(!validate_oauth_state("st-9", "st-8"));
        assert!(!validate_oauth_state("", ""));
        assert!(!validate_oauth_state("st-9", ""));
    }
}
