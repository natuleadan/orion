//! Host allowlisting, proxy header stripping, Bidi/CRLF guards, and HTTP security headers.

use alloc::string::String;
use alloc::vec::Vec;

use crate::error::SecurityError;
use crate::policies::{PermissionsPolicy, ReferrerPolicy};

/// Host header allowlist supporting exact hosts and `*.domain` wildcard suffixes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AllowedHosts {
    patterns: Vec<String>,
}

impl AllowedHosts {
 /// Creates an [`AllowedHosts`] allowlist from lowercase host patterns.
    pub fn new(patterns: impl IntoIterator<Item = impl Into<String>>) -> Self {
        let normalized = patterns
            .into_iter()
            .map(|p| p.into().to_ascii_lowercase())
            .filter(|p| !p.is_empty())
            .collect();
        Self {
            patterns: normalized,
        }
    }

 /// Validates an incoming `Host` header (stripping optional `:port` and checking CRLF).
 ///
 /// # Errors
 ///
 /// Returns [`SecurityError::CrlfInjection`] or [`SecurityError::UntrustedHost`].
    pub fn validate(&self, host_header: &str) -> Result<(), SecurityError> {
        if has_crlf_or_nul(host_header) {
            return Err(SecurityError::CrlfInjection);
        }
        let trimmed = host_header.trim();
        if trimmed.contains('@') || trimmed.contains(',') || trimmed.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(SecurityError::UntrustedHost);
        }
        let host = strip_port(trimmed).to_ascii_lowercase();
        if host.is_empty() || host.starts_with('.') || host.ends_with('.') || host.contains("..") {
            return Err(SecurityError::UntrustedHost);
        }
        let allowed = self.patterns.iter().any(|pat| {
            if let Some(suffix) = pat.strip_prefix("*.") {
                host.len() > suffix.len()
                    && host.ends_with(suffix)
                    && host.as_bytes().get(host.len() - suffix.len() - 1) == Some(&b'.')
            } else {
                host == *pat
            }
        });
        if allowed {
            Ok(())
        } else {
            Err(SecurityError::UntrustedHost)
        }
    }
}

fn strip_port(host: &str) -> &str {
    let trimmed = host.trim();
    if trimmed.starts_with('[') {
        if let Some(end) = trimmed.find(']') {
            return &trimmed[..=end];
        }
        return trimmed;
    }
    match trimmed.rsplit_once(':') {
        Some((h, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => h,
        _ => trimmed,
    }
}

/// Returns `true` if `value` contains `\r`, `\n`, or `\0`.
pub fn has_crlf_or_nul(value: &str) -> bool {
    value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
}

/// Rejects `\r`, `\n`, or `\0` bytes in header values.
///
/// # Errors
///
/// Returns [`SecurityError::CrlfInjection`] if control bytes are found.
pub fn reject_crlf(value: &str) -> Result<&str, SecurityError> {
    if has_crlf_or_nul(value) {
        Err(SecurityError::CrlfInjection)
    } else {
        Ok(value)
    }
}

/// Returns `true` if `value` contains Unicode bidirectional override/isolate controls.
pub fn contains_bidi_control(value: &str) -> bool {
    value.chars().any(|c| {
        matches!(
            c,
            '\u{200E}'
                | '\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        )
    })
}

/// Rejects Unicode bidirectional control characters used in spoofing attacks.
///
/// # Errors
///
/// Returns [`SecurityError::BidiForbidden`] if a Bidi control character is present.
pub fn reject_bidi(value: &str) -> Result<&str, SecurityError> {
    if contains_bidi_control(value) {
        Err(SecurityError::BidiForbidden)
    } else {
        Ok(value)
    }
}

/// Indicates whether a request arrived via a verified trusted reverse proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "binary proxy trust classification")]
pub enum ProxyTrust {
 /// Direct or untrusted peer: identity and forwarding headers must be stripped.
    Untrusted,
 /// Verified trusted proxy peer.
    Trusted,
}

/// Strips untrusted identity/forwarding headers when not arriving from a trusted proxy.
pub fn strip_untrusted_headers(headers: &mut Vec<(String, String)>, trust: ProxyTrust) {
    if trust == ProxyTrust::Trusted {
        return;
    }
    headers.retain(|(name, _)| !is_untrusted_identity_header(name));
}

/// Strips untrusted identity/forwarding headers from a map in place, without
/// materializing a temporary pair vector.
///
/// # Examples
///
/// ```
/// use std::collections::BTreeMap;
///
/// use orion_security::{ProxyTrust, strip_untrusted_headers_map};
///
/// let mut headers = BTreeMap::from([
///     ("X-User-Id".to_owned(), "mallory".to_owned()),
///     ("host".to_owned(), "example.test".to_owned()),
/// ]);
/// strip_untrusted_headers_map(&mut headers, ProxyTrust::Untrusted);
/// assert_eq!(headers.len(), 1);
/// assert!(headers.contains_key("host"));
/// ```
pub fn strip_untrusted_headers_map(
    headers: &mut alloc::collections::BTreeMap<String, String>,
    trust: ProxyTrust,
) {
    if trust == ProxyTrust::Trusted {
        return;
    }
    headers.retain(|name, _| !is_untrusted_identity_header(name));
}

fn is_untrusted_identity_header(name: &str) -> bool {
    const UNTRUSTED: [&str; 12] = [
        "x-user-id",
        "x-org-id",
        "x-user-role",
        "x-tenant-id",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-proto",
        "x-forwarded-port",
        "x-original-url",
        "x-rewrite-url",
        "x-real-ip",
        "forwarded",
    ];
    UNTRUSTED.iter().any(|spoof| name.eq_ignore_ascii_case(spoof))
}

/// HTTP security headers policy applied to protected API responses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityHeadersPolicy {
 /// Emit `X-Content-Type-Options: nosniff`.
    pub nosniff: bool,
 /// `X-Frame-Options` value (for example `"DENY"`).
    pub frame_options: String,
 /// `Cross-Origin-Opener-Policy` value.
    pub coop: String,
 /// `Cross-Origin-Embedder-Policy` value.
    pub coep: String,
 /// `Cross-Origin-Resource-Policy` value.
    pub corp: String,
 /// Optional `Content-Security-Policy` value.
    pub csp: Option<String>,
 /// Whether `csp` is emitted as `Content-Security-Policy-Report-Only`.
    pub csp_report_only: bool,
 /// Optional `Strict-Transport-Security` max-age seconds.
    pub hsts_max_age_secs: Option<u64>,
 /// Append `; preload` to HSTS (requires careful domain opt-in).
    pub hsts_preload: bool,
 /// Comma-joined `Access-Control-Expose-Headers`.
    pub expose_headers: Vec<String>,
 /// Named `Reporting-Endpoints` (`endpoint="url"`, joined with `, `).
    pub reporting_endpoints: Vec<(String, String)>,
 /// Optional `Referrer-Policy` header value.
    pub referrer_policy: Option<ReferrerPolicy>,
 /// Optional `Permissions-Policy` header builder.
    pub permissions_policy: Option<PermissionsPolicy>,
}

impl Default for SecurityHeadersPolicy {
    fn default() -> Self {
        Self {
            nosniff: true,
            frame_options: String::from("DENY"),
            coop: String::from("same-origin"),
            coep: String::from("require-corp"),
            corp: String::from("same-origin"),
            csp: None,
            csp_report_only: false,
            hsts_max_age_secs: Some(31_536_000),
            hsts_preload: false,
            expose_headers: Vec::new(),
            reporting_endpoints: Vec::new(),
            referrer_policy: Some(ReferrerPolicy::StrictOriginWhenCrossOrigin),
            permissions_policy: Some(PermissionsPolicy::restrictive()),
        }
    }
}

impl SecurityHeadersPolicy {
 /// Renders configured security headers as `(name, value)` pairs.
    pub fn render_headers(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        if self.nosniff {
            out.push((String::from("X-Content-Type-Options"), String::from("nosniff")));
        }
        if !self.frame_options.is_empty() {
            out.push((String::from("X-Frame-Options"), self.frame_options.clone()));
        }
        if !self.coop.is_empty() {
            out.push((String::from("Cross-Origin-Opener-Policy"), self.coop.clone()));
        }
        if !self.coep.is_empty() {
            out.push((String::from("Cross-Origin-Embedder-Policy"), self.coep.clone()));
        }
        if !self.corp.is_empty() {
            out.push((String::from("Cross-Origin-Resource-Policy"), self.corp.clone()));
        }
        if let Some(ref csp) = self.csp {
            let name = if self.csp_report_only {
                "Content-Security-Policy-Report-Only"
            } else {
                "Content-Security-Policy"
            };
            out.push((String::from(name), csp.clone()));
        }
        if let Some(max_age) = self.hsts_max_age_secs {
            let mut val = alloc::format!("max-age={max_age}; includeSubDomains");
            if self.hsts_preload {
                val.push_str("; preload");
            }
            out.push((String::from("Strict-Transport-Security"), val));
        }
        if !self.expose_headers.is_empty() {
            out.push((
                String::from("Access-Control-Expose-Headers"),
                self.expose_headers.join(", "),
            ));
        }
        if !self.reporting_endpoints.is_empty() {
            let joined = self
                .reporting_endpoints
                .iter()
                .map(|(name, url)| alloc::format!("{name}=\"{url}\""))
                .collect::<alloc::vec::Vec<_>>()
                .join(", ");
            out.push((String::from("Reporting-Endpoints"), joined));
        }
        if let Some(ref referrer) = self.referrer_policy {
            out.push((String::from("Referrer-Policy"), String::from(referrer.as_header_value())));
        }
        if let Some(ref permissions) = self.permissions_policy {
            let value = permissions.build();
            if !value.is_empty() {
                out.push((String::from("Permissions-Policy"), value));
            }
        }
        out
    }

  /// Validates the policy and returns boot-time warnings.
  ///
  /// `no_std` crates cannot log: the composition root must surface these at
  /// startup (e.g. fail-closed banner or startup checklist).
  ///
  /// # Examples
  ///
  /// ```
  /// use orion_security::SecurityHeadersPolicy;
  ///
  /// let policy = SecurityHeadersPolicy {
  ///     hsts_preload: true,
  ///     ..SecurityHeadersPolicy::default()
  /// };
  /// assert!(policy.validate().iter().any(|w| w.contains("preload")));
  /// ```
    #[must_use]
    pub fn validate(&self) -> alloc::vec::Vec<&'static str> {
        let mut warnings = alloc::vec::Vec::new();
        if self.hsts_preload {
            warnings.push(
                "hsts_preload is irreversible once browsers pin the domain: \
                 confirm full-HTTPS coverage and includeSubDomains before enabling",
            );
            if self
                .hsts_max_age_secs
                .is_none_or(|max_age| max_age < 31_536_000)
            {
                warnings.push(
                    "hsts_preload with max-age under one year is ineligible for preload lists",
                );
            }
        }
        warnings
    }
}

/// Returns boot-time warnings when the optional docs UI lacks CORS or CSP.
///
/// The composition root must surface these before serving documentation.
#[must_use]
pub fn docs_security_warnings(allowed_origins: &[String], csp: Option<&str>) -> Vec<&'static str> {
    let mut warnings = Vec::new();
    if allowed_origins.is_empty() {
        warnings.push("docs UI has no CORS origins: browser asset fetches will fail");
    }
    if csp.is_none_or(|value| value.trim().is_empty()) {
        warnings.push("docs UI has no CSP: configure the Docs profile");
    }
    warnings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn docs_ui_warns_when_cors_or_csp_is_missing() {
        let csp = "default-src 'self'";
        let configured = docs_security_warnings(&alloc::vec![String::from("https://docs.example.test")], Some(csp));
        assert!(configured.is_empty(), "configured docs UI stays silent");
        let no_origins = docs_security_warnings(&[], Some(csp));
        assert_eq!(no_origins.len(), 1, "missing CORS warns once");
        assert!(no_origins[0].contains("CORS"));
        let no_csp = docs_security_warnings(&alloc::vec![String::from("https://docs.example.test")], None);
        assert_eq!(no_csp.len(), 1, "missing CSP warns once");
        assert!(no_csp[0].contains("CSP"));
        let both = docs_security_warnings(&[], Some("  "));
        assert_eq!(both.len(), 2, "blank CSP counts as missing");
    }

    #[test]
    fn map_strip_matches_vector_strip() {
        let mut map = alloc::collections::BTreeMap::from([
            (String::from("X-Forwarded-For"), String::from("198.51.100.1")),
            (String::from("x-real-ip"), String::from("198.51.100.2")),
            (String::from("host"), String::from("example.test")),
        ]);
        strip_untrusted_headers_map(&mut map, ProxyTrust::Untrusted);
        assert_eq!(map.len(), 1, "spoofable identity headers removed from the map");
        assert_eq!(map.get("host").map(String::as_str), Some("example.test"));
        let mut trusted = map.clone();
        trusted.insert(String::from("forwarded"), String::from("for=1.2.3.4"));
        strip_untrusted_headers_map(&mut trusted, ProxyTrust::Trusted);
        assert_eq!(trusted.len(), 2, "trusted proxies keep forwarding headers");
        let mut lookalike = alloc::collections::BTreeMap::from([
            (String::from("X-USER-ID"), String::from("mallory")),
            (String::from("x-\u{dc}ser-id"), String::from("kept")),
        ]);
        strip_untrusted_headers_map(&mut lookalike, ProxyTrust::Untrusted);
        assert_eq!(lookalike.len(), 1, "ASCII case folds, non-ASCII lookalike kept");
        assert!(lookalike.contains_key("x-\u{dc}ser-id"), "non-ASCII name is not a spoof match");
    }
}
