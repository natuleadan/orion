//! RFC 7617 Basic credentials with constant-time comparison.

use alloc::string::{String, ToString};

use orion_crypto::{ct_eq, decode_base64, sha256};

use crate::error::AccessFailure;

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
    if !ct_eq(user.as_bytes(), expected_user.as_bytes())
        || !ct_eq(password.as_bytes(), expected_password.as_bytes())
    {
        return Err(AccessFailure::Unauthorized);
    }
    Ok(())
}

/// Verifies a Basic header against a stored password digest in constant time.
///
/// # Errors
///
/// Returns [`AccessFailure::Unauthorized`] when the header is absent or mismatched.
pub(crate) fn authenticate_basic_credentials_hashed(
    header: Option<&str>,
    expected_user: &str,
    expected_password_digest: &[u8; 32],
) -> Result<(), AccessFailure> {
    let header = header.ok_or(AccessFailure::Unauthorized)?;
    let (user, password) = parse_basic_header(header)?;
    if !ct_eq(user.as_bytes(), expected_user.as_bytes())
        || !ct_eq(&sha256(password.as_bytes()), expected_password_digest)
    {
        return Err(AccessFailure::Unauthorized);
    }
    Ok(())
}

/// Port for external password hashing with rehash and anti-enumeration hooks.
pub trait PasswordHasher: Send + Sync {
    /// Verifies `password` against `encoded_hash`, returning `(valid, needs_rehash)`.
    fn verify(&self, password: &str, encoded_hash: &str) -> (bool, bool);

    /// Executes a constant-cost dummy hash when an account does not exist to prevent timing enumeration.
    fn dummy_verify(&self, password: &str);
}
