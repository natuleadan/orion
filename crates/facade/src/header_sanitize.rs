//! Inbound identity and forwarding header sanitization at the facade boundary.

use orion_contracts::DomainError;
use orion_security::{
    ProxyTrust, SecurityError, contains_bidi_control, has_crlf_or_nul, strip_untrusted_headers,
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
    for (name, value) in headers.iter() {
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
}
