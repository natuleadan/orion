#![doc = include_str!("../README.md")]

#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod canonical;
#[cfg(feature = "cidr-table")]
pub mod cidr;
#[cfg(feature = "alloc")]
pub mod cookie_signing;
#[cfg(feature = "alloc")]
pub use cookie_signing::{KeyRotationStatus, SignedCookieKeyring, VerifiedCookie};
#[cfg(feature = "alloc")]
pub mod csp_nonce;
#[cfg(feature = "alloc")]
pub mod csrf_rules;
#[cfg(feature = "alloc")]
pub mod csrf_signing;
pub mod error;
pub mod headers;
pub mod header_names;
pub mod log;
pub mod outbound;
pub mod policies;
#[cfg(feature = "alloc")]
pub mod profiles;
pub mod ssrf;
pub mod url_norm;
pub mod webhook;

pub use error::SecurityError;
pub use headers::{
    AllowedHosts, ProxyTrust, SecurityHeadersPolicy, TransportPosture, contains_bidi_control,
    first_bidi_control, has_crlf_or_nul, parse_host_authority, reject_bidi, reject_crlf,
    strip_untrusted_headers, strip_untrusted_headers_map,
};
pub use canonical::canonicalize_path;
#[cfg(feature = "cidr-table")]
pub use cidr::{CidrError, IpNet, IpPrefixTable, Ipv4Net, Ipv4PrefixTable, Ipv6Net, Ipv6PrefixTable};
#[cfg(feature = "alloc")]
pub use csp_nonce::{nonce_from_entropy, render_with_nonce};
#[cfg(feature = "alloc")]
pub use csrf_rules::{
    CsrfBody, CsrfCookieMode, CsrfRoute, CsrfSameSite, StrictRpcContentType, generate_csrf_token,
    is_exempt_path, issue_csrf_cookie_with_attrs, issue_csrf_cookie_with_max_age,
    issue_csrf_cookie_with_mode, verify_csrf_request,
};
#[cfg(feature = "alloc")]
pub use csrf_signing::{
    CSRF_TOKEN_TTL_SECS, CsrfContext, mint_signed_csrf_token, verify_signed_csrf_token,
};
pub use log::{
    LogValue, escape_json_string, escape_log_value, escape_log_value_bounded,
    format_structured_log, redact_pii, redact_pii_with_min_digits, redact_secrets, redact_url,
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
pub use url_norm::{normalize_host_ascii, punycode_decode_label, punycode_encode_label, remove_dot_segments};
pub use webhook::{WEBHOOK_REPLAY_WINDOW_MS, WebhookIdCache, fuzz_parse_webhook, verify_webhook_signature};
