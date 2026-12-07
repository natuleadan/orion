//! Post-quantum authentication of wire handshake transcripts.
//!
//! The label is part of the signed bytes: a signature over a handshake
//! transcript can never be replayed as a signature over another domain.
//! Verification is fail-closed and reports only a generic mismatch.

use orion_pq::MlDsa65;
use orion_pq::error::PqError;

use crate::AccessFailure;

/// Domain label prepended to every handshake transcript signature.
pub const HANDSHAKE_LABEL: &[u8] = b"orion/hybrid/v1/auth/";

/// Signs a 32-byte handshake digest with an ML-DSA-65 signing key.
///
/// # Errors
///
/// Returns [`AccessFailure::InvalidInput`] on a length mismatch or
/// [`AccessFailure::SignatureMismatch`] when signing fails.
pub fn sign_handshake(
    secret_key: &[u8],
    transcript: &[u8; 32],
    signature_out: &mut [u8],
) -> Result<(), AccessFailure> {
    let message = labeled(transcript);
    match MlDsa65::sign_with_context(secret_key, &[], &message, signature_out) {
        Ok(()) => Ok(()),
        Err(PqError::InvalidLength | PqError::RandomnessExhausted) => {
            Err(AccessFailure::InvalidInput)
        }
        Err(_) => Err(AccessFailure::SignatureMismatch),
    }
}

/// Verifies a handshake signature against an ML-DSA-65 verification key.
///
/// # Errors
///
/// Returns [`AccessFailure::InvalidInput`] on a length mismatch or
/// [`AccessFailure::SignatureMismatch`] when the signature is invalid.
pub fn verify_handshake(
    public_key: &[u8],
    transcript: &[u8; 32],
    signature: &[u8],
) -> Result<(), AccessFailure> {
    let message = labeled(transcript);
    match MlDsa65::verify_with_context(public_key, &[], &message, signature) {
        Ok(()) => Ok(()),
        Err(PqError::InvalidLength | PqError::RandomnessExhausted) => {
            Err(AccessFailure::InvalidInput)
        }
        Err(_) => Err(AccessFailure::SignatureMismatch),
    }
}

/// Builds the labeled message from a transcript digest.
fn labeled(transcript: &[u8; 32]) -> [u8; HANDSHAKE_LABEL.len() + 32] {
    let mut out = [0_u8; HANDSHAKE_LABEL.len() + 32];
    out[..HANDSHAKE_LABEL.len()].copy_from_slice(HANDSHAKE_LABEL);
    out[HANDSHAKE_LABEL.len()..].copy_from_slice(transcript);
    out
}

#[cfg(test)]
mod tests {
    use super::{HANDSHAKE_LABEL, sign_handshake, verify_handshake};
    use orion_pq::MlDsa65;
    use orion_pq::fake::CounterEntropy;
    use orion_pq::traits::PqSignature;

    #[test]
    fn signs_and_verifies_a_transcript() {
        let mut entropy = CounterEntropy::new(9);
        let mut secret = [0_u8; MlDsa65::SECRET_KEY_LEN];
        let mut public = [0_u8; MlDsa65::PUBLIC_KEY_LEN];
        MlDsa65::generate(&mut entropy, &mut secret, &mut public).expect("keygen");
        let transcript = [7_u8; 32];
        let mut signature = [0_u8; MlDsa65::SIGNATURE_LEN];
        sign_handshake(&secret, &transcript, &mut signature).expect("sign");
        verify_handshake(&public, &transcript, &signature).expect("verify");
        let wrong = [8_u8; 32];
        assert_eq!(
            verify_handshake(&public, &wrong, &signature),
            Err(crate::AccessFailure::SignatureMismatch),
            "transcript bound"
        );
        assert_eq!(
            verify_handshake(&[], &transcript, &signature),
            Err(crate::AccessFailure::InvalidInput),
            "length checked"
        );
        assert!(HANDSHAKE_LABEL.starts_with(b"orion/"), "label root");
    }
}
