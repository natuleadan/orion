//! Conditional CSRF rules: JSON body checks, cookie issuance and route exemptions.

use alloc::format;
use alloc::string::String;

use crate::error::SecurityError;
use crate::headers::has_crlf_or_nul;
use crate::policies::{AuthTransport, CsrfGuard};

/// Body encoding that determines whether the JSON check applies.
///
/// # Examples
///
/// ```
/// use orion_security::CsrfBody;
///
/// assert_ne!(CsrfBody::Json, CsrfBody::Other);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CsrfBody {
    /// `application/json` payload: the token header is mandatory.
    Json,
    /// Any other payload: double-submit cookie and header apply.
    Other,
}

/// Concrete path and its route pattern for a CSRF decision.
///
/// # Examples
///
/// ```
/// use orion_security::CsrfRoute;
///
/// let route = CsrfRoute::new("/users/42", "/users/:id");
/// assert_eq!(route.path, "/users/42");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct CsrfRoute<'a> {
    /// Concrete request path.
    pub path: &'a str,
    /// Declared route pattern containing `:param` placeholders.
    pub pattern: &'a str,
}

impl<'a> CsrfRoute<'a> {
    /// Binds a concrete path to its declared route pattern.
    #[must_use]
    pub const fn new(path: &'a str, pattern: &'a str) -> Self {
        Self { path, pattern }
    }
}

/// Verifies CSRF for a cookie-authenticated state-changing request.
///
/// Routes matching `route.pattern` through [`is_exempt_path`] are skipped;
/// all other cookie-authenticated mutations reuse `CsrfGuard::verify`
/// and its constant-time comparison.
///
/// # Errors
///
/// Returns [`SecurityError::CsrfRejected`] when the transport requires CSRF,
/// the JSON content type is missing, or the double-submit tokens disagree.
///
/// # Examples
///
/// ```
/// use orion_security::{AuthTransport, CsrfBody, CsrfRoute, verify_csrf_request};
///
/// let result = verify_csrf_request(
///     "POST",
///     AuthTransport::Cookie,
///     Some("0123456789abcdef"),
///     Some("0123456789abcdef"),
///     CsrfBody::Other,
///     None,
///     CsrfRoute::new("/orders", "/orders/:id"),
/// );
/// assert!(result.is_ok());
/// ```
pub fn verify_csrf_request(
    method: &str,
    transport: AuthTransport,
    cookie_token: Option<&str>,
    header_token: Option<&str>,
    body: CsrfBody,
    content_type: Option<&str>,
    route: CsrfRoute<'_>,
) -> Result<(), SecurityError> {
    if is_exempt_path(route.path, route.pattern) {
        return Ok(());
    }
    CsrfGuard::new(16).verify(method, transport, cookie_token, header_token)?;
    if body == CsrfBody::Json {
        let is_json = content_type.is_some_and(|value| {
            value
                .split(';')
                .next()
                .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("application/json"))
        });
        if !is_json {
            return Err(SecurityError::CsrfRejected);
        }
    }
    Ok(())
}

/// Cookie attributes applied when issuing or rotating a double-submit CSRF cookie.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CsrfCookieMode {
    /// Append `Secure` flag alongside `Path=/; SameSite=Strict`.
    Secure,
    /// Omit `Secure` flag (`Path=/; SameSite=Strict`) for plaintext local testing.
    Plain,
}

/// Encodes 16 entropy bytes into a 32-character lowercase hex CSRF token.
#[must_use]
pub fn generate_csrf_token(entropy: &[u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(32);
    for &byte in entropy {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

/// Builds a double-submit `Set-Cookie` header value with explicit transport security mode.
///
/// The cookie intentionally remains readable by client scripts (no `HttpOnly`) so
/// browser code can mirror it into the `x-csrf-token` request header.
///
/// # Errors
///
/// Returns [`SecurityError::CrlfInjection`] when `token` contains control bytes,
/// or [`SecurityError::CsrfRejected`] when `token` is shorter than 16 bytes.
pub fn issue_csrf_cookie_with_mode(
    token: &str,
    mode: CsrfCookieMode,
) -> Result<String, SecurityError> {
    if has_crlf_or_nul(token) {
        return Err(SecurityError::CrlfInjection);
    }
    if token.len() < 16 {
        return Err(SecurityError::CsrfRejected);
    }
    Ok(match mode {
        CsrfCookieMode::Secure => format!("csrf_token={token}; Path=/; SameSite=Strict; Secure"),
        CsrfCookieMode::Plain => format!("csrf_token={token}; Path=/; SameSite=Strict"),
    })
}

/// Builds a `Set-Cookie` value for a double-submit CSRF token.
///
/// # Errors
///
/// Returns [`SecurityError::CrlfInjection`] when `token` contains control bytes.
///
/// # Examples
///
/// ```
/// use orion_security::issue_csrf_cookie;
///
/// if let Ok(cookie) = issue_csrf_cookie("0123456789abcdef") {
///     assert!(cookie.contains("SameSite=Strict"));
/// }
/// ```
pub fn issue_csrf_cookie(token: &str) -> Result<String, SecurityError> {
    if has_crlf_or_nul(token) {
        return Err(SecurityError::CrlfInjection);
    }
    Ok(format!(
        "csrf_token={token}; Path=/; HttpOnly; Secure; SameSite=Strict"
    ))
}

/// Matches a concrete path against a route pattern containing `:param` segments.
///
/// # Examples
///
/// ```
/// use orion_security::is_exempt_path;
///
/// assert!(is_exempt_path("/users/42", "/users/:id"));
/// assert!(!is_exempt_path("/admin/42", "/users/:id"));
/// ```
#[must_use]
pub fn is_exempt_path(path: &str, pattern: &str) -> bool {
    let mut actual = path.split('/').filter(|part| !part.is_empty());
    let mut declared = pattern.split('/').filter(|part| !part.is_empty());
    loop {
        match (actual.next(), declared.next()) {
            (None, None) => return true,
            (Some(value), Some(rule)) => {
                if !(rule.strip_prefix(':').is_some_and(|_| !value.is_empty()) || value == rule) {
                    return false;
                }
            }
            _ => return false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "0123456789abcdef";

    #[test]
    fn json_body_requires_json_content_type() {
        assert_eq!(
            verify_csrf_request(
                "POST",
                AuthTransport::Cookie,
                Some(TOKEN),
                Some(TOKEN),
                CsrfBody::Json,
                Some("text/plain"),
                CsrfRoute::new("/orders", "/orders/:id"),
            ),
            Err(SecurityError::CsrfRejected)
        );
        assert!(verify_csrf_request(
            "POST",
            AuthTransport::Cookie,
            Some(TOKEN),
            Some(TOKEN),
            CsrfBody::Json,
            Some("application/json; charset=utf-8"),
            CsrfRoute::new("/orders", "/orders/:id"),
        )
        .is_ok());
    }

    #[test]
    fn cookie_issuance_is_bounded_and_safe() {
        let cookie = issue_csrf_cookie(TOKEN).expect("cookie");
        assert!(cookie.contains("HttpOnly"));
        assert!(cookie.contains("Secure"));
        assert!(cookie.contains("SameSite=Strict"));
        assert_eq!(
            issue_csrf_cookie("a\r\nb"),
            Err(SecurityError::CrlfInjection)
        );
    }

    #[test]
    fn route_exemptions_match_param_placeholders() {
        assert!(is_exempt_path("/users/42", "/users/:id"));
        assert!(!is_exempt_path("/admin/42", "/users/:id"));
        assert!(!is_exempt_path("/users", "/users/:id"));
        assert!(!is_exempt_path("/users/42/posts", "/users/:id"), "extra segment rejects");
        assert!(!is_exempt_path("/users/42", "/users/:id/posts"), "missing segment rejects");
        assert!(is_exempt_path("//users//42/", "/users/:id/"), "empty segments are ignored");
        assert!(is_exempt_path("/", "/"), "root matches root");
        assert!(!is_exempt_path("/", "/users"), "root does not match a segment");
    }

    #[test]
    fn route_pattern_exemption_skips_csrf() {
        assert!(verify_csrf_request(
            "POST",
            AuthTransport::Cookie,
            None,
            None,
            CsrfBody::Other,
            None,
            CsrfRoute::new("/users/42", "/users/:id"),
        )
        .is_ok());
        assert_eq!(
            verify_csrf_request(
                "POST",
                AuthTransport::Cookie,
                None,
                None,
                CsrfBody::Other,
                None,
                CsrfRoute::new("/users", "/users/:id"),
            ),
            Err(SecurityError::CsrfRejected)
        );
    }

    #[test]
    fn header_transport_bypasses_csrf() {
        assert!(verify_csrf_request(
            "DELETE",
            AuthTransport::HeaderToken,
            None,
            None,
            CsrfBody::Other,
            None,
            CsrfRoute::new("/orders/1", "/orders/:id"),
        )
        .is_ok());
    }
}
