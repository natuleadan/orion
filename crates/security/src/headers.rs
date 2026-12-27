//! Host allowlisting, proxy header stripping, Bidi/CRLF guards, and HTTP security headers.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::error::SecurityError;
use crate::policies::{PermissionsPolicy, ReferrerPolicy};

/// Parses and normalizes a `Host` authority value.
///
/// Returns the normalized host (lowercase, one trailing dot removed,
/// IPv6 without brackets, IPv4 canonical) and the explicit port when
/// present. Rejects userinfo, bare IPv6, zones, empty or oversized
/// labels, leading/trailing hyphens or dots, ports above 65535, controls,
/// spaces, and non-ASCII bytes (send punycode for IDN).
///
/// # Errors
///
/// Returns [`SecurityError::UntrustedHost`] when the authority is malformed.
///
/// # Examples
///
/// ```
/// use orion_security::parse_host_authority;
///
/// assert_eq!(parse_host_authority("API.Example.COM:8443").map(|(h, p)| (h, p)), Ok((String::from("api.example.com"), Some(8443))));
/// assert!(parse_host_authority("bad_host").is_err());
/// ```
pub fn parse_host_authority(value: &str) -> Result<(String, Option<u16>), SecurityError> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f || b > 0x7e)
        || trimmed.contains('@')
    {
        return Err(SecurityError::UntrustedHost);
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((inside, after)) = rest.split_once(']') else {
            return Err(SecurityError::UntrustedHost);
        };
        let port = if after.is_empty() {
            None
        } else if let Some(raw) = after.strip_prefix(':') {
            Some(parse_port(raw)?)
        } else {
            return Err(SecurityError::UntrustedHost);
        };
        let addr: core::net::Ipv6Addr = inside
            .parse()
            .map_err(|_e| SecurityError::UntrustedHost)?;
        return Ok((addr.to_string(), port));
    }
    if trimmed.contains('[') || trimmed.contains(']') {
        return Err(SecurityError::UntrustedHost);
    }
    let (host_part, port) = match trimmed.rsplit_once(':') {
        Some((host, raw_port)) => {
            if host.contains(':') {
                return Err(SecurityError::UntrustedHost);
            }
            (host, Some(parse_port(raw_port)?))
        }
        None => (trimmed, None),
    };
    if host_part.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        let addr: core::net::Ipv4Addr = host_part
            .parse()
            .map_err(|_e| SecurityError::UntrustedHost)?;
        return Ok((addr.to_string(), port));
    }
    let host = host_part;
    if host.is_empty() || host.ends_with('.') || host.len() > 253 {
        return Err(SecurityError::UntrustedHost);
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(SecurityError::UntrustedHost);
        }
    }
    Ok((host.to_ascii_lowercase(), port))
}

fn parse_port(raw: &str) -> Result<u16, SecurityError> {
    if raw.is_empty() || raw.len() > 5 || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(SecurityError::UntrustedHost);
    }
    raw.parse::<u16>().map_err(|_err| SecurityError::UntrustedHost)
}

/// Host header allowlist supporting exact hosts and `*.domain` wildcard suffixes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AllowedHosts {
    exact: Vec<String>,
    suffixes: Vec<String>,
    allow_all: bool,
}

impl AllowedHosts {
    /// Creates an [`AllowedHosts`] allowlist from host patterns.
    ///
    /// Patterns are normalized with [`parse_host_authority`] (a pattern
    /// port is accepted and discarded for matching). Entries that fail
    /// to parse are dropped; prefer [`AllowedHosts::try_new`] to reject
    /// them explicitly.
    pub fn new(patterns: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self::try_new(patterns).unwrap_or_default()
    }

    /// Creates an [`AllowedHosts`] allowlist, rejecting malformed patterns.
    ///
    /// # Errors
    ///
    /// Returns [`SecurityError::UntrustedHost`] when any pattern is not a
    /// valid authority or `*.domain` wildcard suffix.
    pub fn try_new(patterns: impl IntoIterator<Item = impl Into<String>>) -> Result<Self, SecurityError> {
        let mut hosts = Self::default();
        for pattern in patterns {
            let pattern = pattern.into();
            let trimmed = pattern.trim();
            if trimmed == "*" {
                hosts.allow_all = true;
            } else if let Some(suffix) = trimmed.strip_prefix("*.") {
                let (host, _port) = parse_host_authority(suffix)?;
                hosts.suffixes.push(format!(".{host}"));
            } else {
                let (host, _port) = parse_host_authority(trimmed)?;
                hosts.exact.push(host);
            }
        }
        Ok(hosts)
    }

    /// Validates an incoming `Host` header against the allowlist.
    ///
    /// # Errors
    ///
    /// Returns [`SecurityError::CrlfInjection`] or [`SecurityError::UntrustedHost`].
    pub fn validate(&self, host_header: &str) -> Result<(), SecurityError> {
        if has_crlf_or_nul(host_header) {
            return Err(SecurityError::CrlfInjection);
        }
        let (host, _port) = parse_host_authority(host_header)?;
        let allowed = self.allow_all
            || self.exact.iter().any(|pat| pat == &host)
            || self
                .suffixes
                .iter()
                .any(|suffix| host.len() > suffix.len() && host.ends_with(suffix.as_str()));
        if allowed {
            Ok(())
        } else {
            Err(SecurityError::UntrustedHost)
        }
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

/// Returns the first Unicode bidirectional override/isolate control in `value`,
/// if any, so callers can report the exact offending codepoint (`U+XXXX`).
#[must_use]
pub fn first_bidi_control(value: &str) -> Option<char> {
    value.chars().find(|c| {
        matches!(
            c,
            '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        )
    })
}

/// Returns `true` if `value` contains Unicode bidirectional override/isolate controls.
pub fn contains_bidi_control(value: &str) -> bool {
    first_bidi_control(value).is_some()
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
    const UNTRUSTED: [&str; 13] = [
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
        "early-data",
    ];
    UNTRUSTED.iter().any(|spoof| name.eq_ignore_ascii_case(spoof))
}

/// Transport posture selecting the HSTS supplement in
/// [`SecurityHeadersPolicy::render_headers_for_transport`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TransportPosture {
    /// Cleartext transport: no HSTS supplement.
    Plain,
    /// TLS transport: supplement a missing HSTS max-age.
    Tls,
}

/// HTTP security headers policy applied to protected API responses.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "flat policy struct: each toggle maps to one emitted header token consumers set independently"
)]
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
 /// Emit `; includeSubDomains` in HSTS (default `true`, the historical
 /// emission; turning it off only makes sense with `hsts_preload` off).
    pub hsts_include_subdomains: bool,
 /// Emit `Origin-Agent-Cluster: ?1` (default `false`).
    pub origin_agent_cluster: bool,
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
            hsts_include_subdomains: true,
            origin_agent_cluster: false,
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
            let mut val = alloc::format!("max-age={max_age}");
            if self.hsts_include_subdomains {
                val.push_str("; includeSubDomains");
            }
            if self.hsts_preload {
                val.push_str("; preload");
            }
            out.push((String::from("Strict-Transport-Security"), val));
        }
        if self.origin_agent_cluster {
            out.push((String::from("Origin-Agent-Cluster"), String::from("?1")));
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

    /// Renders headers for a transport posture: on TLS, a policy with
    /// no HSTS max-age gains the one-year default; an explicitly
    /// configured `Some(age)` is always preserved as-is.
    #[must_use]
    pub fn render_headers_for_transport(&self, posture: TransportPosture) -> alloc::vec::Vec<(String, String)> {
        if posture == TransportPosture::Tls && self.hsts_max_age_secs.is_none() {
            let mut supplemented = self.clone();
            supplemented.hsts_max_age_secs = Some(31_536_000);
            supplemented.render_headers()
        } else {
            self.render_headers()
        }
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
            if !self.hsts_include_subdomains {
                warnings.push("hsts_preload without includeSubDomains is ineligible for preload lists");
            }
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
#[path = "headers_tests.rs"]
mod tests;
