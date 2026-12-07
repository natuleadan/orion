//! Entry point shared by the deterministic corpus replay and the fuzz target.

use crate::MlDsa65;
use crate::error::PqError;

/// Decodes arbitrary bytes through the ML-DSA-65 verification surface.
///
/// Short inputs are ignored. The function never panics on malformed bytes:
/// every verdict is either success or one of the two documented errors.
/// # Panics
///
/// Panics only if an internally produced verdict is outside the documented
/// three-value set, which would signal a decoder invariant violation.
pub fn dsa_fuzz_parse(input: &[u8]) {
    if input.len() < MlDsa65::PUBLIC_KEY_LEN + MlDsa65::SIGNATURE_LEN {
        return;
    }
    let (public, rest) = input.split_at(MlDsa65::PUBLIC_KEY_LEN);
    let (signature, _) = rest.split_at(MlDsa65::SIGNATURE_LEN);
    let verdict = MlDsa65::verify_signature(public, &input[..32], signature);
    assert!(matches!(verdict, Ok(()) | Err(PqError::InvalidSignature | PqError::InvalidLength)), "verdict: {verdict:?}");
}
