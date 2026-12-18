//! Inbound identity and forwarding header sanitization at the facade boundary.

use std::collections::BTreeMap;

use orion_contracts::DomainError;
use orion_security::{
    ProxyTrust, SecurityError, contains_bidi_control, has_crlf_or_nul, strip_untrusted_headers,
    strip_untrusted_headers_map,
};

/// Strips untrusted forwarding headers and rejects control characters in place.
///
/// Only four of the six forwarding-header forms are exercised here; the HTTP
/// route wiring remains a separate, unclosed responsibility.
///
/// # Errors
///
/// Returns [`DomainError`] with `SEC_CRLF_INJECTION` or `SEC_BIDI_FORBIDDEN`.
///
/// # Examples
///
/// ```
/// use orion_facade::header_sanitize::sanitize_inbound_headers;
/// use orion_security::ProxyTrust;
///
/// let mut headers = vec![
///     ("Host".to_owned(), "example.test".to_owned()),
///     ("X-Forwarded-Host".to_owned(), "attacker.test".to_owned()),
/// ];
/// assert!(sanitize_inbound_headers(&mut headers, ProxyTrust::Untrusted).is_ok());
/// assert_eq!(headers.len(), 1);
/// ```
pub fn sanitize_inbound_headers(
    headers: &mut Vec<(String, String)>,
    trust: ProxyTrust,
) -> Result<(), DomainError> {
    strip_untrusted_headers(headers, trust);
    reject_control_headers(headers.iter().map(|(name, value)| (name.as_str(), value.as_str())))
}

/// Sanitizes an inbound header map in place: same stripping and control
/// rejection as [`sanitize_inbound_headers`], without a pair-vector round-trip.
///
/// # Errors
///
/// Returns [`DomainError`] with `SEC_CRLF_INJECTION` or `SEC_BIDI_FORBIDDEN`.
pub(crate) fn sanitize_inbound_map(
    headers: &mut BTreeMap<String, String>,
    trust: ProxyTrust,
) -> Result<(), DomainError> {
    strip_untrusted_headers_map(headers, trust);
    reject_control_headers(headers.iter().map(|(name, value)| (name.as_str(), value.as_str())))
}

fn reject_control_headers<'a>(
    headers: impl Iterator<Item = (&'a str, &'a str)>,
) -> Result<(), DomainError> {
    for (name, value) in headers {
        if has_crlf_or_nul(name) || has_crlf_or_nul(value) {
            return Err(DomainError::from(SecurityError::CrlfInjection));
        }
        if contains_bidi_control(name) || contains_bidi_control(value) {
            return Err(DomainError::from(SecurityError::BidiForbidden));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn untrusted_forwarding_headers_are_removed() {
        let mut headers = vec![
            ("Host".to_owned(), "example.test".to_owned()),
            ("X-Forwarded-Host".to_owned(), "attacker.test".to_owned()),
            ("Forwarded".to_owned(), "for=1.2.3.4".to_owned()),
            ("X-Original-URL".to_owned(), "/admin".to_owned()),
            ("X-Rewrite-URL".to_owned(), "/admin".to_owned()),
        ];
        assert!(sanitize_inbound_headers(&mut headers, ProxyTrust::Untrusted).is_ok());
        assert_eq!(headers.len(), 1);
        assert_eq!(headers[0].0, "Host");
    }

    #[test]
    fn trusted_proxy_keeps_forwarding_headers() {
        let mut headers = vec![("Forwarded".to_owned(), "for=1.2.3.4".to_owned())];
        assert!(sanitize_inbound_headers(&mut headers, ProxyTrust::Trusted).is_ok());
        assert_eq!(headers.len(), 1);
    }

    #[test]
    fn control_characters_are_rejected() {
        let mut crlf = vec![("X-Note".to_owned(), "a\r\nb".to_owned())];
        assert_eq!(
            sanitize_inbound_headers(&mut crlf, ProxyTrust::Untrusted).unwrap_err().code(),
            "SEC_CRLF_INJECTION"
        );
        let mut bidi = vec![("X-Note".to_owned(), "file\u{202e}txt.exe".to_owned())];
        assert_eq!(
            sanitize_inbound_headers(&mut bidi, ProxyTrust::Untrusted).unwrap_err().code(),
            "SEC_BIDI_FORBIDDEN"
        );
    }

    #[test]
    fn map_sanitization_matches_vector_sanitization() {
        let mut headers = BTreeMap::from([
            ("Host".to_owned(), "example.test".to_owned()),
            ("X-Forwarded-For".to_owned(), "198.51.100.1".to_owned()),
            ("X-Tenant-Id".to_owned(), "spoofed".to_owned()),
        ]);
        sanitize_inbound_map(&mut headers, ProxyTrust::Untrusted).expect("clean map");
        assert_eq!(headers.len(), 1);
        assert_eq!(headers.get("Host").map(String::as_str), Some("example.test"));
        let mut bidi = BTreeMap::from([("X-Note".to_owned(), "file\u{202e}txt".to_owned())]);
        assert_eq!(
            sanitize_inbound_map(&mut bidi, ProxyTrust::Untrusted).unwrap_err().code(),
            "SEC_BIDI_FORBIDDEN"
        );
        let mut crlf = BTreeMap::from([("X-Note".to_owned(), "a\r\nb".to_owned())]);
        assert_eq!(
            sanitize_inbound_map(&mut crlf, ProxyTrust::Untrusted).unwrap_err().code(),
            "SEC_CRLF_INJECTION"
        );
    }
}
