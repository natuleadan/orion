//! CSP, Referrer-Policy, Permissions-Policy and HSTS builders.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::error::SecurityError;
use crate::headers::has_crlf_or_nul;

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
