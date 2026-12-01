//! Validated JWT claim set for the strict HS256 issuer and verifier.

use alloc::string::String;

/// Claims carried by an issued or verified JWT.
///
/// `iss`, `aud`, and `nbf` are optional: absent claims are accepted, while a
/// configured issuer/audience expectation rejects mismatches and a future
/// `nbf` is always rejected.
///
/// # Examples
///
/// ```
/// use orion_auth::TokenClaims;
///
/// let claims = TokenClaims {
///     sub: String::from("user"),
///     purpose: String::from("access"),
///     iat: 1_000,
///     exp: 2_000,
///     auth_time: 1_000,
///     ..Default::default()
/// };
/// assert_eq!(claims.sub, "user");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TokenClaims {
    /// Subject (`sub`).
    pub sub: String,
    /// Token purpose (`"access"`, `"refresh"`, `"mfa"`).
    pub purpose: String,
    /// Issued-at Unix timestamp in seconds.
    pub iat: u64,
    /// Expiration Unix timestamp in seconds.
    pub exp: u64,
    /// Authentication timestamp in seconds for `RequireRecentAuth`.
    pub auth_time: u64,
    /// Optional issuer (`iss`).
    pub iss: Option<String>,
    /// Optional audience (`aud`).
    pub aud: Option<String>,
    /// Optional not-before timestamp in seconds (`nbf`).
    pub nbf: Option<u64>,
}
