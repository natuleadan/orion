//! RFC 7617 Basic credentials with constant-time comparison.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use orion_crypto::{ct_eq, decode_base64};

use crate::error::AccessFailure;
use crate::AuthPrincipal;
use crate::CredentialSource;

/// Returns `true` when `value` is a valid RFC 6750 `token68` credential:
/// one or more of ALPHA / DIGIT / `-` / `.` / `_` / `~` / `+` / `/`,
/// followed by optional `=` padding at the very end.
#[must_use]
pub fn is_token68(value: &str) -> bool {
    let core = value.trim_end_matches('=');
    !core.is_empty()
        && core
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'+' | b'/'))
}

/// Parses an `Authorization: Bearer <token68>` header strictly: the scheme
/// is case-insensitive, exactly one space separates it from the token, and
/// the token must be valid `token68` (see [`is_token68`]).
///
/// # Examples
///
/// ```
/// use orion_auth::parse_bearer_token;
///
/// assert_eq!(parse_bearer_token("Bearer abc.def-123"), Some("abc.def-123"));
/// assert_eq!(parse_bearer_token("Bearer  two.spaces"), None);
/// assert_eq!(parse_bearer_token("Bearer has space"), None);
/// assert_eq!(parse_bearer_token("Basic dXNlcg=="), None);
/// ```
#[must_use]
pub fn parse_bearer_token(header: &str) -> Option<&str> {
    let trimmed = header.trim();
    let (scheme, rest) = trimmed.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") || rest.starts_with(' ') || !is_token68(rest) {
        return None;
    }
    Some(rest)
}

/// Parses an `Authorization: Basic <base64>` header into user and password.
///
/// # Errors
///
/// Returns [`AccessFailure::InvalidToken`] for an unknown scheme, invalid Base64,
/// non-UTF-8 bytes, or a payload without the `user:pass` separator.
///
/// # Examples
///
/// ```
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use orion_auth::parse_basic_header;
///
/// let parsed = parse_basic_header("Basic dXNlcjpwYXNz");
/// assert_eq!(parsed.map(|(u, p)| (u, p)), Ok((String::from("user"), String::from("pass"))));
/// # Ok(())
/// # }
/// ```
pub fn parse_basic_header(header: &str) -> Result<(String, String), AccessFailure> {
    let (scheme, value) = header.split_once(' ').ok_or(AccessFailure::InvalidToken)?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return Err(AccessFailure::InvalidToken);
    }
    let decoded = decode_base64(value.trim()).map_err(|_err| AccessFailure::InvalidToken)?;
    let text = core::str::from_utf8(&decoded).map_err(|_err| AccessFailure::InvalidToken)?;
    let (user, pass) = text.split_once(':').ok_or(AccessFailure::InvalidToken)?;
    Ok((user.to_string(), pass.to_string()))
}

/// Verifies a Basic header against expected credentials in constant time.
///
/// # Errors
///
/// Returns [`AccessFailure::Unauthorized`] when the header is absent or mismatched.
///
/// # Examples
///
/// ```
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use orion_auth::authenticate_basic_credentials;
///
/// assert!(authenticate_basic_credentials(Some("basic dXNlcjpwYXNz"), "user", "pass").is_ok());
/// # Ok(())
/// # }
/// ```
pub fn authenticate_basic_credentials(
    header: Option<&str>,
    expected_user: &str,
    expected_password: &str,
) -> Result<(), AccessFailure> {
    let header = header.ok_or(AccessFailure::Unauthorized)?;
    let (user, password) = parse_basic_header(header)?;
    let user_ok = ct_eq(user.as_bytes(), expected_user.as_bytes());
    let password_ok = ct_eq(password.as_bytes(), expected_password.as_bytes());
    if !(user_ok & password_ok) {
        return Err(AccessFailure::Unauthorized);
    }
    Ok(())
}

/// Verifies a parsed password against an optionally-stored digest, always
/// running `hash` exactly once. An unknown user (`stored: None`) hashes
/// against an all-zero dummy digest and discards the result, so the
/// dominant cost is identical whether the account exists or not.
pub(crate) fn verify_basic_digest_with<H>(
    password: &str,
    stored: Option<&[u8; 32]>,
    hash: H,
) -> bool
where
    H: FnOnce(&[u8]) -> [u8; 32],
{
    let digest = hash(password.as_bytes());
    let expected = stored.copied().unwrap_or([0u8; 32]);
    let password_ok = ct_eq(&digest, &expected);
    password_ok & stored.is_some()
}

/// Port for external password hashing with rehash and anti-enumeration hooks.
pub trait PasswordHasher: Send + Sync {
    /// Verifies `password` against `encoded_hash`, returning `(valid, needs_rehash)`.
    fn verify(&self, password: &str, encoded_hash: &str) -> (bool, bool);

    /// Executes a constant-cost dummy hash when an account does not exist to prevent timing enumeration.
    fn dummy_verify(&self, password: &str);
}

/// Builds the RFC 7617 `WWW-Authenticate` challenge value for `realm`.
///
/// Returns `None` when the realm cannot be emitted safely (empty, or
/// containing a quote or control character).
///
/// # Examples
///
/// ```
/// use orion_auth::basic_challenge;
///
/// assert_eq!(
///     basic_challenge("Restricted").as_deref(),
///     Some("Basic realm=\"Restricted\", charset=\"UTF-8\"")
/// );
/// assert_eq!(basic_challenge("bad\"realm"), None);
/// ```
#[must_use]
pub fn basic_challenge(realm: &str) -> Option<String> {
    auth_challenge("Basic", realm)
}

/// Builds a `WWW-Authenticate` challenge value for `scheme` and `realm`.
///
/// Returns `None` when the scheme is not a valid token or the realm cannot
/// be emitted safely (empty, or containing a quote or control character).
/// The `charset` parameter is emitted only for the `Basic` scheme.
///
/// # Examples
///
/// ```
/// use orion_auth::auth_challenge;
///
/// assert_eq!(
///     auth_challenge("Bearer", "Restricted").as_deref(),
///     Some("Bearer realm=\"Restricted\"")
/// );
/// assert_eq!(auth_challenge("Bad Scheme", "Restricted"), None);
/// assert_eq!(auth_challenge("Bearer", "bad\"realm"), None);
/// ```
#[must_use]
pub fn auth_challenge(scheme: &str, realm: &str) -> Option<String> {
    if realm.is_empty() || realm.bytes().any(|b| b == b'"' || b < 0x20 || b == 0x7f) {
        return None;
    }
    if scheme.is_empty()
        || !scheme.bytes().all(|b| (0x21..=0x7e).contains(&b) && !matches!(b, b'"' | b'\\' | b'(' | b')' | b'<' | b'>' | b'@' | b',' | b';' | b':' | b'/' | b'[' | b']' | b'?' | b'=' | b'{' | b'}'))
    {
        return None;
    }
    if scheme.eq_ignore_ascii_case("basic") {
        Some(alloc::format!("{scheme} realm=\"{realm}\", charset=\"UTF-8\""))
    } else {
        Some(alloc::format!("{scheme} realm=\"{realm}\""))
    }
}


/// Optional extra parameters appended to a `WWW-Authenticate`
/// challenge (RFC 6750 `error_description`/`error_uri`/`scope`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChallengeExtras {
    /// Human-readable `error_description` value.
    pub error_description: Option<String>,
    /// Documentation `error_uri` value.
    pub error_uri: Option<String>,
    /// Space-separated `scope` value.
    pub scope: Option<String>,
}

/// Builds a challenge like [`auth_challenge`] plus any present
/// extras, in `error_description`, `error_uri`, `scope` order.
///
/// Returns `None` when the base challenge or any present extra
/// cannot be emitted safely (quote or control characters).
///
/// # Examples
///
/// ```
/// use orion_auth::{ChallengeExtras, auth_challenge_with_extras};
///
/// let extras = ChallengeExtras { scope: Some(String::from("read")), ..ChallengeExtras::default() };
/// assert_eq!(
///     auth_challenge_with_extras("Bearer", "api", &extras).as_deref(),
///     Some("Bearer realm=\"api\", scope=\"read\"")
/// );
/// ```
#[must_use]
pub fn auth_challenge_with_extras(scheme: &str, realm: &str, extras: &ChallengeExtras) -> Option<String> {
    let mut out = auth_challenge(scheme, realm)?;
    for (name, value) in [
        ("error_description", &extras.error_description),
        ("error_uri", &extras.error_uri),
        ("scope", &extras.scope),
    ] {
        if let Some(value) = value {
            if value.is_empty() || value.bytes().any(|b| b == b'"' || b < 0x20 || b == 0x7f) {
                return None;
            }
            let _ = core::fmt::Write::write_fmt(&mut out, format_args!(", {name}=\"{value}\""));
        }
    }
    Some(out)
}

impl crate::router::AuthRouter {
    /// Registers Basic credentials; only password digests are retained.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_auth::{CredentialSource, AuthRouter};
    ///
    /// let router = AuthRouter::new(vec![CredentialSource::Basic])
    ///     .with_basic_user("user", "pass");
    /// assert!(router.authenticate_basic(Some("Basic dXNlcjpwYXNz")).is_ok());
    /// ```
    #[must_use]
    pub fn with_basic_user(mut self, user: &str, password: &str) -> Self {
        self.basic_users
            .insert(String::from(user), crate::router::secret_digest(password));
        self
    }

    /// Authenticates an RFC 7617 Basic header in constant time.
    ///
    /// # Errors
    ///
    /// Returns [`AccessFailure::Unauthorized`] if the header is absent or invalid.
    pub fn authenticate_basic(&self, header: Option<&str>) -> Result<AuthPrincipal, AccessFailure> {
        let header = header.ok_or(AccessFailure::Unauthorized)?;
        let (user, password) = crate::basic::parse_basic_header(header)?;
        let stored = self.basic_users.get(&user);
        let ok = crate::basic::verify_basic_digest_with(&password, stored, orion_crypto::sha256);
        if !ok {
            return Err(AccessFailure::Unauthorized);
        }
        Ok(AuthPrincipal {
            subject_id: user,
            tenant_id: None,
            roles: Vec::new(),
            source: CredentialSource::Basic,
            requires_csrf: true,
        })
    }

    /// Sets the RFC 7617 realm emitted by [`Self::basic_realm`].
    ///
    /// Values that cannot be emitted safely (empty, quotes, controls) are
    /// ignored, keeping the previous realm.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_auth::{AuthRouter, CredentialSource};
    ///
    /// let router = AuthRouter::new(vec![CredentialSource::Basic]).with_basic_realm("api");
    /// assert_eq!(router.basic_realm(), "api");
    /// ```
    #[must_use]
    pub fn with_basic_realm(mut self, realm: &str) -> Self {
        if crate::basic::basic_challenge(realm).is_some() {
            self.basic_realm = String::from(realm);
        }
        self
    }

    /// Returns the configured Basic realm used for `WWW-Authenticate`.
    #[must_use]
    pub fn basic_realm(&self) -> &str {
        &self.basic_realm
    }
}

#[cfg(test)]
mod tests {
    use core::cell::Cell;

    use super::{authenticate_basic_credentials, verify_basic_digest_with};
    use orion_crypto::sha256;

    #[test]
    fn dummy_digest_is_computed_for_unknown_users() {
        let calls = Cell::new(0_u32);
        let unknown = verify_basic_digest_with("pw", None, |bytes| {
            calls.set(calls.get() + 1);
            sha256(bytes)
        });
        assert!(!unknown);
        assert_eq!(calls.get(), 1, "unknown user still pays the hash");

        let calls = Cell::new(0_u32);
        let stored = sha256(b"right");
        let wrong = verify_basic_digest_with("pw", Some(&stored), |bytes| {
            calls.set(calls.get() + 1);
            sha256(bytes)
        });
        assert!(!wrong);
        assert_eq!(calls.get(), 1);

        let right = verify_basic_digest_with("right", Some(&stored), sha256);
        assert!(right);
    }

    #[test]
    fn extended_challenge_appends_safe_extras_and_rejects_unsafe() {
        let extras = crate::basic::ChallengeExtras {
            error_description: Some(alloc::string::String::from("expired token")),
            error_uri: Some(alloc::string::String::from("https://example.invalid/errors")),
            scope: Some(alloc::string::String::from("read write")),
        };
        let rendered = crate::basic::auth_challenge_with_extras("Bearer", "api", &extras).expect("safe extras render");
        assert!(rendered.contains("error_description=\"expired token\""), "description emitted: {rendered}");
        assert!(rendered.contains("error_uri=\"https://example.invalid/errors\""), "uri emitted");
        assert!(rendered.contains("scope=\"read write\""), "scope emitted");
        let hostile = crate::basic::ChallengeExtras { error_uri: Some(alloc::string::String::from("bad\"uri")), ..Default::default() };
        assert_eq!(crate::basic::auth_challenge_with_extras("Bearer", "api", &hostile), None, "quote-bearing extra rejected whole");
    }

    #[test]
    fn wrong_user_and_wrong_password_both_fail() {
        assert!(authenticate_basic_credentials(Some("basic dXNlcjpwYXNz"), "other", "pass").is_err());
        assert!(authenticate_basic_credentials(Some("basic dXNlcjpwYXNz"), "user", "nope").is_err());
    }
}
