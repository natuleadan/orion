//! CORS, CSRF, CSP, Referrer-Policy, and Permissions-Policy guards (`#![no_std] + alloc`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use orion_crypto::ct_eq;

use crate::error::SecurityError;
use crate::headers::{contains_bidi_control, has_crlf_or_nul};

/// Whether a CORS policy permits credentials (`Access-Control-Allow-Credentials`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CredentialsMode {
 /// Credentials are omitted; wildcard `*` origins are permitted.
    Omit,
 /// Credentials are allowed; wildcard `*` origins are strictly rejected.
    Include,
}

/// Result of evaluating an incoming CORS preflight or simple request.
///
/// # Examples
///
/// ```
/// use orion_security::CorsOutcome;
///
/// assert_eq!(CorsOutcome::MethodNotAllowed, CorsOutcome::MethodNotAllowed);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CorsOutcome {
    /// Request is permitted; carries only the allowed requested headers.
    Allowed {
        /// Validated origin echoed in the response.
        origin: String,
        /// Intersection of requested and configured headers.
        headers: Vec<String>,
    },
    /// `OPTIONS` arrived without an `Origin`; no CORS headers may be echoed.
    MethodNotAllowed,
    /// Origin or requested headers failed validation.
    Denied,
}

/// Strict Cross-Origin Resource Sharing policy rejecting wildcard `*` with credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorsPolicy {
    allowed_origins: Vec<String>,
    credentials: CredentialsMode,
    allowed_methods: Vec<String>,
    allowed_headers: Vec<String>,
    max_age_secs: Option<u32>,
}

impl CorsPolicy {
 /// Creates a new strict CORS policy for explicit origins.
 ///
 /// # Errors
 ///
 /// Returns [`SecurityError::InvalidUrl`] if [`CredentialsMode::Include`] is paired with `*`.
    pub fn new(
        allowed_origins: impl IntoIterator<Item = impl Into<String>>,
        credentials: CredentialsMode,
    ) -> Result<Self, SecurityError> {
        let origins: Vec<String> = allowed_origins.into_iter().map(Into::into).collect();
        if matches!(credentials, CredentialsMode::Include)
            && origins.iter().any(|o| {
                let trimmed = o.trim();
                let normalized = Self::host_of(trimmed).to_ascii_lowercase();
                normalized == "*" || normalized.starts_with("*.")
            })
        {
            return Err(SecurityError::InvalidUrl);
        }
        Ok(Self {
            allowed_origins: origins,
            credentials,
            allowed_methods: alloc::vec![
                String::from("GET"),
                String::from("POST"),
                String::from("PUT"),
                String::from("PATCH"),
                String::from("DELETE"),
            ],
            allowed_headers: alloc::vec![
                String::from("content-type"),
                String::from("authorization"),
                String::from("x-csrf-token"),
            ],
            max_age_secs: None,
        })
    }

 /// Sets the preflight cache lifetime advertised in `Access-Control-Max-Age`.
    #[must_use]
    pub const fn with_max_age_secs(mut self, max_age_secs: u32) -> Self {
        self.max_age_secs = Some(max_age_secs);
        self
    }

 /// Replaces the set of HTTP methods allowed for CORS preflight requests.
    #[must_use]
    pub fn with_allowed_methods(
        mut self,
        methods: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.allowed_methods = methods.into_iter().map(Into::into).collect();
        self
    }

 /// Replaces the set of headers allowed for CORS preflight requests.
    #[must_use]
    pub fn with_allowed_headers(
        mut self,
        headers: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.allowed_headers = headers.into_iter().map(Into::into).collect();
        self
    }

 /// Returns `true` when `method` is permitted by this policy.
    #[must_use]
    pub fn allows_method(&self, method: &str) -> bool {
        let target = method.trim();
        self.allowed_methods
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(target))
    }

 /// Returns `true` when `header` is permitted by this policy.
    #[must_use]
    pub fn allows_header(&self, header: &str) -> bool {
        let target = header.trim();
        self.allowed_headers
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(target))
    }

 /// Returns the configured `Access-Control-Max-Age` duration in seconds, if set.
    #[must_use]
    pub const fn max_age_secs(&self) -> Option<u32> {
        self.max_age_secs
    }

 /// Evaluates whether an incoming `Origin` header is permitted.
 ///
 /// # Errors
 ///
 /// Returns [`SecurityError::CrlfInjection`] or [`SecurityError::UntrustedHost`] if rejected.
    pub fn evaluate_origin<'a>(&self, origin: &'a str) -> Result<&'a str, SecurityError> {
        if has_crlf_or_nul(origin) {
            return Err(SecurityError::CrlfInjection);
        }
        if self
            .allowed_origins
            .iter()
            .any(|o| o == "*" || o.eq_ignore_ascii_case(origin))
        {
            Ok(origin)
        } else {
            Err(SecurityError::UntrustedHost)
        }
    }

 /// Answers a Private Network Access preflight when the validated origin
 /// requests a private target (`Access-Control-Request-Private-Network`).
 ///
 /// Returns the `Access-Control-Allow-Private-Network` grant for validated
 /// origins only; `None` otherwise (fail-closed, no ambient grant).
    #[must_use]
    pub fn private_network_grant(&self, validated_origin: &str, request_header: Option<&str>) -> Option<(&'static str, String)> {
        if !matches!(request_header, Some("true")) {
            return None;
        }
        if self
            .allowed_origins
            .iter()
            .any(|o| o == "*" || o.eq_ignore_ascii_case(validated_origin))
        {
            return Some((
                "access-control-allow-private-network",
                String::from("true"),
            ));
        }
        None
    }

 /// Emits CORS response headers for a validated origin.
    pub fn response_headers(&self, validated_origin: &str) -> Vec<(&'static str, String)> {
        let mut out = alloc::vec![
            ("access-control-allow-origin", String::from(validated_origin)),
            ("vary", String::from("Origin")),
            ("access-control-allow-methods", self.allowed_methods.join(", ")),
            ("access-control-allow-headers", self.allowed_headers.join(", ")),
        ];
        if matches!(self.credentials, CredentialsMode::Include) {
            out.push(("access-control-allow-credentials", String::from("true")));
        }
        if let Some(secs) = self.max_age_secs {
            out.push(("access-control-max-age", alloc::format!("{secs}")));
        }
        out
    }

    /// Evaluates an origin and its requested headers under this policy.
    ///
    /// `OPTIONS` without an `Origin` yields [`CorsOutcome::MethodNotAllowed`]
    /// and never echoes CORS headers. Wildcard `*.domain` excludes the apex,
    /// sibling suffixes, and any wildcard when credentials are included.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_security::{CorsOutcome, CorsPolicy, CredentialsMode};
    ///
    /// if let Ok(policy) =
    ///     CorsPolicy::new(["https://*.example.com"], CredentialsMode::Omit)
    /// {
    ///     let requested = vec!["content-type".to_owned()];
    ///     if let CorsOutcome::Allowed { headers, .. } =
    ///         policy.evaluate_origin_rules("GET", Some("https://api.example.com"), &requested)
    ///     {
    ///         assert_eq!(headers.len(), 1);
    ///     }
    /// }
    /// ```
    #[must_use]
    pub fn evaluate_origin_rules(
        &self,
        method: &str,
        origin: Option<&str>,
        requested_headers: &[String],
    ) -> CorsOutcome {
        if method.eq_ignore_ascii_case("OPTIONS") && origin.is_none() {
            return CorsOutcome::MethodNotAllowed;
        }
        let Some(origin) = origin else {
            return CorsOutcome::Denied;
        };
        if has_crlf_or_nul(origin) || contains_bidi_control(origin) {
            return CorsOutcome::Denied;
        }
        let host = Self::host_of(origin);
        let permitted = self.allowed_origins.iter().any(|pattern| {
            let pattern = Self::host_of(pattern.trim());
            if pattern == "*" {
                return !matches!(self.credentials, CredentialsMode::Include);
            }
            let lower = pattern.to_ascii_lowercase();
            if let Some(suffix) = lower.strip_prefix("*.") {
                return host.len() > suffix.len()
                    && host.ends_with(suffix)
                    && host.as_bytes().get(host.len() - suffix.len() - 1) == Some(&b'.');
            }
            lower == host
        });
        if !permitted {
            return CorsOutcome::Denied;
        }
        let headers = requested_headers
            .iter()
            .filter(|requested| {
                self.allowed_headers
                    .iter()
                    .any(|allowed| allowed.eq_ignore_ascii_case(requested.as_str()))
            })
            .cloned()
            .collect();
        CorsOutcome::Allowed {
            origin: String::from(origin),
            headers,
        }
    }

    fn host_of(origin: &str) -> &str {
        let without_scheme = origin
            .strip_prefix("https://")
            .or_else(|| origin.strip_prefix("http://"))
            .unwrap_or(origin);
        match without_scheme.rsplit_once(':') {
            Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
                host
            }
            _ => without_scheme,
        }
    }
}

/// Transport mechanism carrying the primary authentication credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuthTransport {
 /// Credential arrived via browser `Cookie` header (CSRF required on mutations).
    Cookie,
 /// Credential arrived via explicit `Authorization` or API-key header (CSRF bypassed).
    HeaderToken,
}

/// Synchronizer/double-submit CSRF guard enforced only for cookie-authenticated requests.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CsrfGuard {
    min_token_len: usize,
}

impl CsrfGuard {
 /// Creates a [`CsrfGuard`] requiring tokens of at least `min_token_len` bytes.
    pub const fn new(min_token_len: usize) -> Self {
        Self { min_token_len }
    }

 /// Verifies CSRF token when `transport` is [`AuthTransport::Cookie`] and method mutates state.
 ///
 /// # Errors
 ///
 /// Returns [`SecurityError::CsrfRejected`] if cookie auth is used with missing or mismatched tokens.
    pub fn verify(
        &self,
        method: &str,
        transport: AuthTransport,
        cookie_token: Option<&str>,
        header_token: Option<&str>,
    ) -> Result<(), SecurityError> {
        if matches!(transport, AuthTransport::HeaderToken)
            || matches!(method, "GET" | "HEAD" | "OPTIONS")
        {
            return Ok(());
        }
        let (Some(cookie), Some(header)) = (cookie_token, header_token) else {
            return Err(SecurityError::CsrfRejected);
        };
        if cookie.len() < self.min_token_len || !ct_eq(cookie.as_bytes(), header.as_bytes()) {
            return Err(SecurityError::CsrfRejected);
        }
        Ok(())
    }
}

/// Content-Security-Policy header builder with secure defaults.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CspBuilder {
    directives: Vec<String>,
}

impl CspBuilder {
 /// Creates a baseline `default-src 'self'` CSP builder.
    pub fn strict() -> Self {
        Self {
            directives: alloc::vec![
                String::from("default-src 'self'"),
                String::from("object-src 'none'"),
                String::from("frame-ancestors 'none'"),
            ],
        }
    }

 /// Appends a custom directive (rejecting CRLF bytes).
 ///
 /// # Errors
 ///
 /// Returns [`SecurityError::CrlfInjection`] if `directive` contains CR/LF/NUL.
    pub fn directive(mut self, directive: &str) -> Result<Self, SecurityError> {
        if has_crlf_or_nul(directive) {
            return Err(SecurityError::CrlfInjection);
        }
        self.directives.push(String::from(directive));
        Ok(self)
    }

 /// Renders the serialized `Content-Security-Policy` header value.
    pub fn build(&self) -> String {
        self.directives.join("; ")
    }
}

/// CSP deployment profile: strict for APIs, permissive for the docs UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum CspProfile {
    /// Strict API profile with no inline scripts, styles, or plugins.
    #[default]
    Api,
    /// Docs UI profile allowing inline styles and data images for renderers.
    Docs,
}

impl CspProfile {
    /// Builds the serialized `Content-Security-Policy` value for this profile.
    #[must_use]
    pub fn build(self) -> String {
        let mut builder = CspBuilder::strict();
        if self == Self::Docs {
            builder
                .directives
                .push(String::from("style-src 'self' 'unsafe-inline'"));
            builder
                .directives
                .push(String::from("img-src 'self' data:"));
        }
        builder.build()
    }
}

/// `Referrer-Policy` header values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum ReferrerPolicy {
 /// `no-referrer`
    NoReferrer,
 /// `strict-origin-when-cross-origin`
    #[default]
    StrictOriginWhenCrossOrigin,
 /// `same-origin`
    SameOrigin,
}

impl ReferrerPolicy {
 /// Returns the canonical HTTP header value.
    pub const fn as_header_value(self) -> &'static str {
        match self {
            Self::NoReferrer => "no-referrer",
            Self::StrictOriginWhenCrossOrigin => "strict-origin-when-cross-origin",
            Self::SameOrigin => "same-origin",
        }
    }
}

/// `Permissions-Policy` header builder restricting browser capabilities.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PermissionsPolicy {
    features: Vec<String>,
}

impl PermissionsPolicy {
 /// Creates a policy disabling geolocation, microphone, and camera by default.
    pub fn restrictive() -> Self {
        Self {
            features: alloc::vec![
                String::from("geolocation=()"),
                String::from("microphone=()"),
                String::from("camera=()"),
            ],
        }
    }

 /// Renders the serialized `Permissions-Policy` header value.
    pub fn build(&self) -> String {
        self.features.join(", ")
    }
}

/// `Strict-Transport-Security` header configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HstsOptions {
    max_age_seconds: u64,
    include_subdomains: bool,
    preload: bool,
}

impl HstsOptions {
 /// Creates an [`HstsOptions`] with the given `max_age_seconds`.
    pub const fn new(max_age_seconds: u64) -> Self {
        Self {
            max_age_seconds,
            include_subdomains: false,
            preload: false,
        }
    }

 /// Enables `includeSubDomains`.
    #[must_use]
    pub const fn with_subdomains(mut self) -> Self {
        self.include_subdomains = true;
        self
    }

 /// Enables `preload`.
    #[must_use]
    pub const fn with_preload(mut self) -> Self {
        self.preload = true;
        self
    }

 /// Formats the `Strict-Transport-Security` header value.
    pub fn format_header(self) -> String {
        let mut value = format!("max-age={}", self.max_age_seconds);
        if self.include_subdomains {
            value.push_str("; includeSubDomains");
        }
        if self.preload {
            value.push_str("; preload");
        }
        value
    }
}
