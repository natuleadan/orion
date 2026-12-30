//! Conditional CSRF rules: JSON body checks, cookie issuance and route exemptions.

use alloc::format;
use alloc::string::String;

use crate::error::SecurityError;
use crate::headers::has_crlf_or_nul;
use crate::csrf_signing::CsrfContext;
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

/// Verifies CSRF for a request described by a [`CsrfContext`].
///
/// Safe methods and header-token transports need no double-submit. For
/// cookie-transported mutations the ambient origin signals are checked
/// first (see `csrf_signing`), then the token itself: signed with expiry
/// when the context carries a signing key, unsigned double-submit
/// otherwise. There is no path-pattern self-exemption; per-route opt-out
/// is the caller's `CsrfEnforcement::Disabled` equivalent, applied by
/// the caller before invoking this function.
///
/// # Errors
///
/// Returns [`SecurityError::CsrfRejected`] when the transport requires
/// CSRF, an origin signal is hostile or malformed, the tokens disagree
/// or are expired, or the JSON content type is missing.
///
/// # Examples
///
/// ```
/// use orion_security::{AuthTransport, CsrfBody, CsrfContext, verify_csrf_request};
///
/// let ctx = CsrfContext::new("POST", AuthTransport::Cookie)
///     .with_cookie_token(Some("0123456789abcdef"))
///     .with_header_token(Some("0123456789abcdef"))
///     .with_host("api.example.com")
///     .with_scheme(Some("https"))
///     .with_origin(Some("https://api.example.com"));
/// assert!(verify_csrf_request(&ctx).is_ok());
/// ```
pub fn verify_csrf_request(ctx: &CsrfContext<'_>) -> Result<(), SecurityError> {
    let requires = !matches!(ctx.transport, AuthTransport::HeaderToken)
        && !matches!(ctx.method, "GET" | "HEAD" | "OPTIONS");
    if requires {
        crate::csrf_signing::check_origin_layer(ctx)?;
        crate::csrf_signing::check_token_layer(ctx)?;
    } else {
        CsrfGuard::new(16).verify(ctx.method, ctx.transport, ctx.cookie_token, ctx.header_token)?;
    }
    if ctx.body == CsrfBody::Json {
        let is_json = ctx.content_type.is_some_and(|value| {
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

/// `SameSite` attribute carried by an issued CSRF cookie.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum CsrfSameSite {
    /// Restrict the cookie to same-site requests (default).
    #[default]
    Strict,
    /// Allow top-level cross-site safe-method sends.
    Lax,
    /// Allow cross-site sends (requires `Secure` in browsers).
    None,
}

impl CsrfSameSite {
    /// Returns the wire spelling of this attribute value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "Strict",
            Self::Lax => "Lax",
            Self::None => "None",
        }
    }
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
    issue_csrf_cookie_with_max_age(token, mode, None)
}

/// Builds a `Set-Cookie` value for a double-submit CSRF token, optionally
/// bounded by `Max-Age` (the signed-token lifetime when signing is on).
///
/// Tokens containing `;`, `=`, spaces, or controls are rejected so a
/// public token cannot inject cookie attributes.
///
/// # Errors
///
/// Returns [`SecurityError::CrlfInjection`] when `token` contains CR, LF,
/// or NUL, or [`SecurityError::CsrfRejected`] when it is shorter than 16
/// bytes or carries attribute-breaking characters.
///
/// # Examples
///
/// ```
/// use orion_security::{issue_csrf_cookie_with_max_age, CsrfCookieMode};
///
/// let cookie = issue_csrf_cookie_with_max_age("0123456789abcdef", CsrfCookieMode::Secure, Some(1800))
///     .expect("hex token issues");
/// assert!(cookie.contains("SameSite=Strict"));
/// assert!(cookie.contains("Max-Age=1800"));
/// ```
pub fn issue_csrf_cookie_with_max_age(
    token: &str,
    mode: CsrfCookieMode,
    max_age_secs: Option<u64>,
) -> Result<String, SecurityError> {
    issue_csrf_cookie_with_attrs(token, mode, max_age_secs, CsrfSameSite::Strict)
}

/// Builds a `Set-Cookie` value with an explicit `SameSite` choice.
///
/// # Errors
///
/// Returns [`SecurityError`] like [`issue_csrf_cookie_with_max_age`].
pub fn issue_csrf_cookie_with_attrs(
    token: &str,
    mode: CsrfCookieMode,
    max_age_secs: Option<u64>,
    same_site: CsrfSameSite,
) -> Result<String, SecurityError> {
    if has_crlf_or_nul(token) {
        return Err(SecurityError::CrlfInjection);
    }
    if token.len() < 16
        || token.bytes().any(|b| b == b';' || b == b'=' || b <= 0x20 || b == 0x7f)
    {
        return Err(SecurityError::CsrfRejected);
    }
    let secure_suffix = match mode {
        CsrfCookieMode::Secure => "; Secure",
        CsrfCookieMode::Plain => "",
    };
    let base = format!("csrf_token={token}; Path=/; SameSite={}{secure_suffix}", same_site.as_str());
    Ok(match max_age_secs {
        Some(secs) => format!("{base}; Max-Age={secs}"),
        None => base,
    })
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

/// Opt-in pre-context `Content-Type` gate rejecting CORS-simple media types on RPC mutations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrictRpcContentType {
    allowed: alloc::vec::Vec<String>,
}

impl Default for StrictRpcContentType {
    fn default() -> Self {
        Self::new()
    }
}

impl StrictRpcContentType {
    /// Creates a strict RPC content-type policy allowing `application/json` and `application/jsonl`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            allowed: alloc::vec![
                String::from("application/json"),
                String::from("application/jsonl"),
            ],
        }
    }

    /// Adds an extra allowed media-type essence (normalized to ASCII lowercase).
    #[must_use]
    pub fn with_allowed_media_type(mut self, media_type: impl Into<String>) -> Self {
        let essence = media_type
            .into()
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if !essence.is_empty() && !Self::is_simple_browser_type(&essence) && !self.allowed.contains(&essence) {
            self.allowed.push(essence);
        }
        self
    }

    /// Verifies that non-safe HTTP methods carry an allowlisted, non-simple `Content-Type`.
    ///
    /// # Errors
    ///
    /// Returns [`SecurityError::UnsupportedMediaType`] (`415`) when the header is missing or disallowed.
    pub fn verify(&self, method: &str, content_type: Option<&str>) -> Result<(), SecurityError> {
        if method.eq_ignore_ascii_case("GET")
            || method.eq_ignore_ascii_case("HEAD")
            || method.eq_ignore_ascii_case("OPTIONS")
        {
            return Ok(());
        }
        let raw = content_type.ok_or(SecurityError::UnsupportedMediaType)?;
        let essence = raw.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
        if essence.is_empty() || Self::is_simple_browser_type(&essence) {
            return Err(SecurityError::UnsupportedMediaType);
        }
        if self.allowed.iter().any(|allowed| allowed == &essence) {
            Ok(())
        } else {
            Err(SecurityError::UnsupportedMediaType)
        }
    }

    fn is_simple_browser_type(essence: &str) -> bool {
        matches!(
            essence,
            "text/plain" | "application/x-www-form-urlencoded" | "multipart/form-data"
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "0123456789abcdef";

    #[test]
    fn json_body_requires_json_content_type() {
        let words = |content_type: Option<&'static str>| {
            crate::csrf_signing::CsrfContext::new("POST", AuthTransport::Cookie)
                .with_cookie_token(Some(TOKEN))
                .with_header_token(Some(TOKEN))
                .with_body(CsrfBody::Json)
                .with_content_type(content_type)
        };
        assert_eq!(
            verify_csrf_request(&words(Some("text/plain"))),
            Err(SecurityError::CsrfRejected)
        );
        assert!(verify_csrf_request(&words(Some("application/json; charset=utf-8"))).is_ok());
    }

    #[test]
    fn cookie_issuance_is_bounded_and_safe() {
        let cookie = issue_csrf_cookie_with_mode(TOKEN, CsrfCookieMode::Secure).expect("cookie");
        assert!(!cookie.contains("HttpOnly"), "unified emitter stays script-readable for double-submit mirroring");
        assert!(cookie.contains("Secure"));
        assert!(cookie.contains("SameSite=Strict"));
        assert_eq!(
            issue_csrf_cookie_with_mode("a\r\nb", CsrfCookieMode::Secure),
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
    fn route_pattern_no_longer_exempts_csrf() {
        let ctx = crate::csrf_signing::CsrfContext::new("POST", AuthTransport::Cookie)
            .with_cookie_token(None)
            .with_header_token(None);
        assert_eq!(verify_csrf_request(&ctx), Err(SecurityError::CsrfRejected));
    }

    #[test]
    fn same_site_choice_reaches_the_cookie_string() {
        let lax = super::issue_csrf_cookie_with_attrs("0123456789abcdef0123456789abcdef", super::CsrfCookieMode::Plain, None, super::CsrfSameSite::Lax).expect("lax cookie");
        assert!(lax.contains("SameSite=Lax"), "{lax}");
        assert!(!lax.contains("Strict"), "{lax}");
        let strict = super::issue_csrf_cookie_with_max_age("0123456789abcdef0123456789abcdef", super::CsrfCookieMode::Secure, None).expect("strict cookie");
        assert!(strict.contains("SameSite=Strict; Secure"), "{strict}");
    }

    #[test]
    fn strict_rpc_content_type_rejects_simple_requests_and_allows_json() {
        let policy = super::StrictRpcContentType::new();
        assert!(policy.verify("GET", None).is_ok());
        assert!(policy.verify("POST", Some("application/json; charset=utf-8")).is_ok());
        assert!(policy.verify("POST", Some("application/jsonl")).is_ok());
        assert_eq!(policy.verify("POST", None), Err(SecurityError::UnsupportedMediaType));
        assert_eq!(policy.verify("POST", Some("text/plain")), Err(SecurityError::UnsupportedMediaType));
        assert_eq!(
            policy.verify("POST", Some("application/x-www-form-urlencoded")),
            Err(SecurityError::UnsupportedMediaType)
        );
    }
}
