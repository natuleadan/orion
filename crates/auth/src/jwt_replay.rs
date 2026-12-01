//! Observable replay outcomes for the `fuzz_jwt_verify` corpus.

use crate::jwt::TokenIssuer;

/// Secret shared by the fuzz entry point and the frozen corpus.
pub const JWT_FUZZ_SECRET: &[u8] = b"test-secret-0123456789abcdef";

/// Result of replaying one corpus seed through the real verifier.
///
/// # Examples
///
/// ```
/// use orion_auth::jwt_replay::{JwtReplay, replay_jwt};
///
/// let outcome = replay_jwt(b"not-a-token").expect("utf-8 seed");
/// assert!(matches!(outcome, JwtReplay::Rejected));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum JwtReplay {
    /// The seed verified as an HS256 access token.
    Verified,
    /// The verifier rejected the seed.
    Rejected,
}

/// Replays one corpus seed with [`JWT_FUZZ_SECRET`].
///
/// Returns `None` only for non-UTF-8 input.
///
/// # Examples
///
/// ```
/// use orion_auth::jwt_replay::replay_jwt;
///
/// assert_eq!(replay_jwt(&[0xff]), None);
/// ```
#[must_use]
pub fn replay_jwt(data: &[u8]) -> Option<JwtReplay> {
    let text = core::str::from_utf8(data).ok()?.trim();
    let issuer = TokenIssuer::new("k1", JWT_FUZZ_SECRET);
    Some(match issuer.verify(text, "access", 1_000) {
        Ok(_) => JwtReplay::Verified,
        Err(_) => JwtReplay::Rejected,
    })
}
