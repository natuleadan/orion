//! Zero-dependency HTTP security headers, Bidi/host guards, and SSRF policy enforcement.

#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod error;
pub mod headers;
pub mod ssrf;

pub use error::SecurityError;
pub use headers::{
    AllowedHosts, ProxyTrust, SecurityHeadersPolicy, contains_bidi_control, has_crlf_or_nul,
    reject_bidi, reject_crlf, strip_untrusted_headers,
};
pub use ssrf::{SsrfPolicy, fuzz_parse_ssrf};
