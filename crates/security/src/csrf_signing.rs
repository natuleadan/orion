//! Signed CSRF tokens with expiry and the origin layer for stateless
//! double-submit verification.
//!
//! A signed token binds its own expiry: `hex(nonce16 ‖ exp_be64 ‖ mac16)`
//! where `mac = HMAC-SHA256(secret, CONTEXT ‖ nonce ‖ exp)[..16]`. Without
//! a configured secret the verifier falls back to the unsigned
//! length-plus-constant-time double-submit check in [`super::policies::CsrfGuard`].

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use orion_crypto::{ct_eq, hmac_sha256};

use crate::error::SecurityError;
use crate::policies::{AuthTransport, CsrfGuard};

/// Lifetime of a minted signed CSRF token, in seconds (30 minutes).
pub const CSRF_TOKEN_TTL_SECS: u64 = 1800;

const CSRF_MAC_CONTEXT: &[u8] = b"orion-csrf-v1";

/// Everything a CSRF verification needs beyond the guard itself: the
/// ambient origin signals and, optionally, the signing key and clock.
#[derive(Debug, Clone, Copy)]
pub struct CsrfContext<'a> {
    pub(crate) method: &'a str,
    pub(crate) transport: AuthTransport,
    pub(crate) cookie_token: Option<&'a str>,
    pub(crate) header_token: Option<&'a str>,
    pub(crate) origin: Option<&'a str>,
    pub(crate) referer: Option<&'a str>,
    pub(crate) sec_fetch_site: Option<&'a str>,
    pub(crate) host: &'a str,
    pub(crate) scheme: Option<&'a str>,
    pub(crate) trusted_origins: &'a [&'a str],
    pub(crate) signing_key: Option<[u8; 32]>,
    pub(crate) now_unix: u64,
    pub(crate) body: crate::csrf_rules::CsrfBody,
    pub(crate) content_type: Option<&'a str>,
}

impl<'a> CsrfContext<'a> {
    /// Creates a context for `method` carried by `transport`.
    #[must_use]
    pub const fn new(method: &'a str, transport: AuthTransport) -> Self {
        Self {
            method,
            transport,
            cookie_token: None,
            header_token: None,
            origin: None,
            referer: None,
            sec_fetch_site: None,
            host: "",
            scheme: None,
            trusted_origins: &[],
            signing_key: None,
            now_unix: 0,
            body: crate::csrf_rules::CsrfBody::Other,
            content_type: None,
        }
    }

    /// Sets the body kind used for the JSON content-type check.
    #[must_use]
    pub const fn with_body(mut self, body: crate::csrf_rules::CsrfBody) -> Self {
        self.body = body;
        self
    }

    /// Sets the raw `Content-Type` header value, when present.
    #[must_use]
    pub const fn with_content_type(mut self, content_type: Option<&'a str>) -> Self {
        self.content_type = content_type;
        self
    }

    /// Sets the cookie-carried token paired with [`Self::with_header_token`].
    #[must_use]
    pub const fn with_cookie_token(mut self, token: Option<&'a str>) -> Self {
        self.cookie_token = token;
        self
    }

    /// Sets the header-carried token mirrored from the cookie.
    #[must_use]
    pub const fn with_header_token(mut self, token: Option<&'a str>) -> Self {
        self.header_token = token;
        self
    }

    /// Sets the raw `Origin` header value, when present.
    #[must_use]
    pub const fn with_origin(mut self, origin: Option<&'a str>) -> Self {
        self.origin = origin;
        self
    }

    /// Sets the raw `Referer` header value, when present.
    #[must_use]
    pub const fn with_referer(mut self, referer: Option<&'a str>) -> Self {
        self.referer = referer;
        self
    }

    /// Sets the raw `Sec-Fetch-Site` header value, when present.
    #[must_use]
    pub const fn with_sec_fetch_site(mut self, value: Option<&'a str>) -> Self {
        self.sec_fetch_site = value;
        self
    }

    /// Sets the expected host (authority without scheme) for origin checks.
    #[must_use]
    pub const fn with_host(mut self, host: &'a str) -> Self {
        self.host = host;
        self
    }

    /// Sets the expected scheme (`http`/`https`); `None` compares hosts only.
    #[must_use]
    pub const fn with_scheme(mut self, scheme: Option<&'a str>) -> Self {
        self.scheme = scheme;
        self
    }

    /// Sets additional trusted origins (full `scheme://host[:port]` values).
    #[must_use]
    pub const fn with_trusted_origins(mut self, origins: &'a [&'a str]) -> Self {
        self.trusted_origins = origins;
        self
    }

    /// Enables signed-token verification with `key`.
    #[must_use]
    pub const fn with_signing_key(mut self, key: [u8; 32]) -> Self {
        self.signing_key = Some(key);
        self
    }

    /// Sets the verification clock (unix seconds).
    #[must_use]
    pub const fn with_now_unix(mut self, now_unix: u64) -> Self {
        self.now_unix = now_unix;
        self
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Mints a signed CSRF token for `nonce` expiring at `exp_unix` (unix seconds).
///
/// # Examples
///
/// ```
/// use orion_security::mint_signed_csrf_token;
///
/// let token = mint_signed_csrf_token(&[7u8; 32], &[3u8; 16], 1_900_000_000);
/// assert_eq!(token.len(), 80);
/// ```
#[must_use]
pub fn mint_signed_csrf_token(secret: &[u8; 32], nonce: &[u8; 16], exp_unix: u64) -> String {
    let mut message = Vec::with_capacity(CSRF_MAC_CONTEXT.len() + 16 + 8);
    message.extend_from_slice(CSRF_MAC_CONTEXT);
    message.extend_from_slice(nonce);
    message.extend_from_slice(&exp_unix.to_be_bytes());
    let mac = hmac_sha256(secret, &message);
    let mut raw = Vec::with_capacity(40);
    raw.extend_from_slice(nonce);
    raw.extend_from_slice(&exp_unix.to_be_bytes());
    raw.extend_from_slice(&mac[..16]);
    hex_encode(&raw)
}

/// Verifies `token` against `secret` at `now_unix` (constant-time MAC check).
///
/// # Examples
///
/// ```
/// use orion_security::{mint_signed_csrf_token, verify_signed_csrf_token};
///
/// let token = mint_signed_csrf_token(&[7u8; 32], &[3u8; 16], 1_900_000_000);
/// assert!(verify_signed_csrf_token(&[7u8; 32], &token, 1_800_000_000));
/// assert!(!verify_signed_csrf_token(&[7u8; 32], &token, 1_900_000_001));
/// ```
#[must_use]
pub fn verify_signed_csrf_token(secret: &[u8; 32], token: &str, now_unix: u64) -> bool {
    let bytes = token.as_bytes();
    if bytes.len() != 80 {
        return false;
    }
    let mut raw = [0u8; 40];
    for (idx, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let (Some(high), Some(low)) = (hex_val(pair[0]), hex_val(pair[1])) else {
            return false;
        };
        raw[idx] = high * 16 + low;
    }
    let mut exp_bytes = [0u8; 8];
    exp_bytes.copy_from_slice(&raw[16..24]);
    if u64::from_be_bytes(exp_bytes) <= now_unix {
        return false;
    }
    let mut message = Vec::with_capacity(CSRF_MAC_CONTEXT.len() + 16 + 8);
    message.extend_from_slice(CSRF_MAC_CONTEXT);
    message.extend_from_slice(&raw[..16]);
    message.extend_from_slice(&raw[16..24]);
    let expected = hmac_sha256(secret, &message);
    ct_eq(&raw[24..40], &expected[..16])
}

fn host_and_port(authority: &str) -> (&str, Option<u16>) {
    if let Some(rest) = authority.strip_prefix('[') {
        if let Some((inside, after)) = rest.split_once(']') {
            let port = after.strip_prefix(':').and_then(|p| p.parse::<u16>().ok());
            return (inside, port);
        }
        return (authority, None);
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
            (host, port.parse::<u16>().ok())
        }
        _ => (authority, None),
    }
}

fn normalize_host(host: &str) -> String {
    let (name, _port) = host_and_port(host.trim());
    let mut normalized = name.to_ascii_lowercase();
    if normalized.ends_with('.') {
        normalized.pop();
    }
    normalized
}

/// Normalized `scheme://host[:port]` form of an origin-like value, or
/// `None` when it carries userinfo or is otherwise not an origin.
fn normalize_origin(value: &str) -> Option<String> {
    let (scheme, authority) = value.split_once("://")?;
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let authority = authority.split('/').next().unwrap_or(authority);
    if authority.contains('@') {
        return None;
    }
    let scheme = scheme.trim().to_ascii_lowercase();
    let (host, port) = host_and_port(authority);
    let host = normalize_host(host);
    if host.is_empty() {
        return None;
    }
    let default_port = match scheme.as_str() {
        "http" => Some(80),
        "https" => Some(443),
        _ => None,
    };
    match port {
        Some(p) if Some(p) != default_port => Some(format!("{scheme}://{host}:{p}")),
        _ => Some(format!("{scheme}://{host}")),
    }
}

fn origin_accepted(ctx: &CsrfContext<'_>, origin: &str) -> bool {
    let Some(normalized) = normalize_origin(origin) else {
        return false;
    };
    if ctx
        .trusted_origins
        .iter()
        .any(|trusted| normalize_origin(trusted).as_deref() == Some(normalized.as_str()))
    {
        return true;
    }
    if let Some(scheme) = ctx.scheme {
        let scheme_lower = scheme.to_ascii_lowercase();
        let (host, port) = host_and_port(ctx.host);
        let host = normalize_host(host);
        let default_port = match scheme_lower.as_str() {
            "http" => Some(80),
            "https" => Some(443),
            _ => None,
        };
        let expected = match port {
            Some(p) if Some(p) != default_port => format!("{scheme_lower}://{host}:{p}"),
            _ => format!("{scheme_lower}://{host}"),
        };
        normalized == expected
    } else {
        let origin_host = normalized
            .split_once("://")
            .map_or("", |(_, authority)| authority);
        let (name, _port) = host_and_port(origin_host);
        name == normalize_host(ctx.host)
    }
}

fn referer_accepted(ctx: &CsrfContext<'_>) -> bool {
    ctx.referer.is_some_and(|referer| origin_accepted(ctx, referer))
}

/// Origin/Referer/Sec-Fetch layer for cookie-transported unsafe requests.
///
/// Precedence: malformed `Sec-Fetch-Site` rejects; a present non-`null`
/// `Origin` must be same-origin or trusted; an absent or `"null"` origin
/// on HTTPS requires a same-origin `Referer`; on plain HTTP the token
/// check alone decides.
pub(crate) fn check_origin_layer(ctx: &CsrfContext<'_>) -> Result<(), SecurityError> {
    if let Some(value) = ctx.sec_fetch_site {
        let value = value.trim();
        if !matches!(value, "same-origin" | "none" | "cross-site" | "same-site") {
            return Err(SecurityError::CsrfRejected);
        }
    }
    match ctx.origin {
        Some(origin) if origin.trim() != "null" => {
            if origin_accepted(ctx, origin) {
                Ok(())
            } else {
                Err(SecurityError::CsrfRejected)
            }
        }
        _ => {
            let https = ctx.scheme.is_some_and(|s| s.eq_ignore_ascii_case("https"));
            if https {
                if referer_accepted(ctx) {
                    Ok(())
                } else {
                    Err(SecurityError::CsrfRejected)
                }
            } else {
                Ok(())
            }
        }
    }
}

/// Verifies the token layer: signed when a key is configured (constant-time
/// MAC plus expiry, after cookie/header equality), unsigned double-submit
/// otherwise. Callers gate this behind the guard's requires-check.
pub(crate) fn check_token_layer(ctx: &CsrfContext<'_>) -> Result<(), SecurityError> {
    match ctx.signing_key {
        Some(secret) => {
            let (Some(cookie), Some(header)) = (ctx.cookie_token, ctx.header_token) else {
                return Err(SecurityError::CsrfRejected);
            };
            if !ct_eq(cookie.as_bytes(), header.as_bytes())
                || !verify_signed_csrf_token(&secret, cookie, ctx.now_unix)
            {
                return Err(SecurityError::CsrfRejected);
            }
            Ok(())
        }
        None => CsrfGuard::new(16).verify(ctx.method, ctx.transport, ctx.cookie_token, ctx.header_token),
    }
}
