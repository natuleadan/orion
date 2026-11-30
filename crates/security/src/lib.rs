//! Zero-dependency HTTP security headers, Bidi/host guards, and SSRF policy enforcement.

#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod canonical;
pub mod error;
pub mod headers;
pub mod log;
pub mod outbound;
pub mod policies;
pub mod ssrf;
pub mod webhook;

pub use error::SecurityError;
pub use headers::{
    AllowedHosts, ProxyTrust, SecurityHeadersPolicy, contains_bidi_control, has_crlf_or_nul,
    reject_bidi, reject_crlf, strip_untrusted_headers,
};
pub use canonical::canonicalize_path;
pub use log::{escape_log_value, format_structured_log};
pub use outbound::HeaderSanitize;
pub use policies::{
    AuthTransport, CorsPolicy, CredentialsMode, CspBuilder, CsrfGuard, HstsOptions,
    PermissionsPolicy, ReferrerPolicy,
};
pub use ssrf::{SsrfPolicy, fuzz_parse_ssrf};
pub use webhook::{WebhookIdCache, fuzz_parse_webhook, verify_webhook_signature};
