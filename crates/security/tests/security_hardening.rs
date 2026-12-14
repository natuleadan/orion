//! Regression tests for SSRF obfuscated literals, Host spoofing, and default security headers.

use orion_security::{AllowedHosts, SecurityError, SecurityHeadersPolicy, SsrfPolicy};

#[test]
fn ssrf_blocks_short_form_mixed_radix_and_trailing_dot_ipv4() {
    let policy = SsrfPolicy::default();
    for blocked in [
        "https://127.1/latest/meta-data",
        "https://10.1/admin",
        "https://169.254.169/latest",
        "https://127.0.1/",
        "https://0x7f.0.0.1/",
        "https://0x7f.1/",
        "https://0177.1/",
        "https://localhost./",
        "https://127.0.0.1./",
        "https://127.0.0.1../",
    ] {
        assert_eq!(
            policy.validate_url(blocked),
            Err(SecurityError::SsrfBlocked),
            "obfuscated SSRF target must fail closed: {blocked}",
        );
    }
    assert_eq!(
        policy.validate_url("https://v2.1.example.com/health"),
        Ok(()),
        "legitimate domain with numeric labels stays allowed",
    );
}

#[test]
fn allowed_hosts_rejects_userinfo_commas_whitespace_and_empty_labels() {
    let hosts = AllowedHosts::new(["api.example.com", "*.example.com"]);
    assert_eq!(hosts.validate("sub.example.com:8443"), Ok(()));
    for spoofed in [
        "evil.com@sub.example.com",
        "api.example.com, evil.com",
        "api.example.com evil.com",
        ".example.com",
        "sub..example.com",
        "sub.example.com.",
    ] {
        assert_eq!(
            hosts.validate(spoofed),
            Err(SecurityError::UntrustedHost),
            "spoofed Host must be rejected: {spoofed}",
        );
    }
}

#[test]
fn security_headers_default_emits_referrer_and_permissions_policy() {
    let rendered = SecurityHeadersPolicy::default().render_headers();
    assert!(
        rendered
            .iter()
            .any(|(k, v)| k == "Referrer-Policy" && v == "strict-origin-when-cross-origin"),
        "Referrer-Policy must be emitted by default",
    );
    assert!(
        rendered
            .iter()
            .any(|(k, v)| k == "Permissions-Policy" && v.contains("geolocation=()")),
        "Permissions-Policy must be emitted by default",
    );
}
