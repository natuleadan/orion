//! Zero-dependency HTTP security headers, Bidi/host guards, and SSRF policy enforcement.

#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod canonical;
#[cfg(feature = "alloc")]
pub mod csp_nonce;
#[cfg(feature = "alloc")]
pub mod csrf_rules;
pub mod error;
pub mod headers;
pub mod log;
pub mod outbound;
pub mod policies;
#[cfg(feature = "alloc")]
pub mod profiles;
pub mod ssrf;
pub mod webhook;

pub use error::SecurityError;
pub use headers::{
    AllowedHosts, ProxyTrust, SecurityHeadersPolicy, contains_bidi_control, has_crlf_or_nul,
    reject_bidi, reject_crlf, strip_untrusted_headers, strip_untrusted_headers_map,
};
pub use canonical::canonicalize_path;
#[cfg(feature = "alloc")]
pub use csp_nonce::{nonce_from_entropy, render_with_nonce};
#[cfg(feature = "alloc")]
pub use csrf_rules::{
    CsrfBody, CsrfCookieMode, CsrfRoute, generate_csrf_token, is_exempt_path, issue_csrf_cookie,
    issue_csrf_cookie_with_mode, verify_csrf_request,
};
pub use log::{
    LogValue, escape_json_string, escape_log_value, format_structured_log,
    format_typed_log, format_typed_log_json,
};
pub use outbound::HeaderSanitize;
pub use policies::{
    AuthTransport, CorsOutcome, CorsPolicy, CredentialsMode, CspBuilder, CsrfGuard, HstsOptions,
    PermissionsPolicy, ReferrerPolicy,
};
#[cfg(feature = "alloc")]
pub use profiles::{SsrfProfile, TrustedCidrs, VlanSsrfPolicy};
pub use ssrf::{SsrfPolicy, fuzz_parse_ssrf};
pub use webhook::{WebhookIdCache, fuzz_parse_webhook, verify_webhook_signature};
