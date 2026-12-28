//! Error taxonomy for `orion-auth`.

use core::fmt;

use orion_contracts::{DomainError, ErrorKind};

/// Authentication and authorization errors.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AccessFailure {
 /// Missing or invalid credentials (`401`).
    Unauthorized,
 /// Valid credentials but insufficient privileges (`403`).
    Forbidden,
 /// Anti-oracle masked missing/unauthorized resource (`404`).
    NotFound,
 /// Token or session has expired.
    TokenExpired,
 /// Rejected `alg::none`, `jku`/`x5u`, or algorithm confusion.
    TokenAlgorithmRejected,
 /// Malformed JWT or base64url encoding.
    InvalidToken,
 /// Signature verification failed.
    SignatureMismatch,
 /// Replay nonce or TOTP step already consumed.
    ReplayDetected,
 /// Sensitive action requires a fresh authentication timestamp.
    RecentAuthRequired,
 /// Role hierarchy contains a cycle.
    RoleCycleDetected,
 /// Cookie violates `__Host-` or `__Secure-` invariants.
    InvalidCookiePolicy,
 /// Too large input or missing store clock source.
    InvalidInput,
 /// Too many failed MFA attempts; the subject is temporarily blocked.
    AccountLocked,
 /// Password hash creation failed.
    PasswordHashFailed,
    /// External session store is unavailable or timed out (fail-closed).
    StoreUnavailable,
}

impl fmt::Display for AccessFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unauthorized => f.write_str("authentication required"),
            Self::Forbidden => f.write_str("access denied"),
            Self::NotFound => f.write_str("resource not found"),
            Self::TokenExpired => f.write_str("token or session expired"),
            Self::TokenAlgorithmRejected => f.write_str("token algorithm or header rejected"),
            Self::InvalidToken => f.write_str("malformed token"),
            Self::SignatureMismatch => f.write_str("signature verification failed"),
            Self::ReplayDetected => f.write_str("replay detected"),
            Self::RecentAuthRequired => f.write_str("recent authentication required"),
            Self::RoleCycleDetected => f.write_str("cycle detected in role hierarchy"),
            Self::InvalidCookiePolicy => f.write_str("cookie prefix policy violated"),
            Self::InvalidInput => f.write_str("invalid input"),
            Self::AccountLocked => f.write_str("account temporarily locked"),
            Self::PasswordHashFailed => f.write_str("password hash creation failed"),
            Self::StoreUnavailable => f.write_str("session store unavailable"),
        }
    }
}

impl core::error::Error for AccessFailure {}

const _: fn() = || {
    fn assert_core_error<T: core::error::Error>() {}
    assert_core_error::<AccessFailure>();
};

impl From<AccessFailure> for DomainError {
    fn from(err: AccessFailure) -> Self {
        let (kind, code, msg) = match err {
            AccessFailure::Unauthorized => (ErrorKind::Unauthorized, "AUTHENTICATION_REQUIRED", "authentication required"),
            AccessFailure::Forbidden => (ErrorKind::Forbidden, "PERMISSION_DENIED", "access denied"),
            AccessFailure::NotFound => (ErrorKind::NotFound, "AUTH_NOT_FOUND", "resource not found"),
            AccessFailure::TokenExpired => (ErrorKind::Unauthorized, "AUTH_EXPIRED", "token or session expired"),
            AccessFailure::TokenAlgorithmRejected => {
                (ErrorKind::Unauthorized, "AUTH_ALG_REJECTED", "token algorithm rejected")
            }
            AccessFailure::InvalidToken => (ErrorKind::Unauthorized, "TOKEN_REJECTED", "malformed token"),
            AccessFailure::SignatureMismatch => (ErrorKind::Unauthorized, "AUTH_BAD_SIG", "signature mismatch"),
            AccessFailure::ReplayDetected => (ErrorKind::Unauthorized, "AUTH_REPLAY", "replay detected"),
            AccessFailure::RecentAuthRequired => {
                (ErrorKind::Forbidden, "AUTH_RECENT_REQUIRED", "recent authentication required")
            }
            AccessFailure::RoleCycleDetected => {
                (ErrorKind::InvalidInput, "AUTH_ROLE_CYCLE", "role hierarchy cycle detected")
            }
            AccessFailure::InvalidCookiePolicy => {
                (ErrorKind::InvalidInput, "AUTH_COOKIE_POLICY", "cookie prefix policy violated")
            }
            AccessFailure::InvalidInput => {
                (ErrorKind::InvalidInput, "AUTH_INVALID_INPUT", "invalid input")
            }
            AccessFailure::AccountLocked => {
                (ErrorKind::RateLimited, "AUTH_ACCOUNT_LOCKED", "account temporarily locked")
            }
            AccessFailure::PasswordHashFailed => {
                (ErrorKind::Internal, "AUTH_PASSWORD_HASH_FAILED", "password hash creation failed")
            }
            AccessFailure::StoreUnavailable => {
                (ErrorKind::Unavailable, "SESSION_STORE_UNAVAILABLE", "session store unavailable")
            }
        };
        Self::new(kind, code, msg)
    }
}

#[cfg(test)]
mod tests {
    use super::AccessFailure;

    #[test]
    fn auth_error_implements_core_error_unconditionally() {
        fn assert_core_error<T: core::error::Error>() {}
        assert_core_error::<AccessFailure>();
    }
}
