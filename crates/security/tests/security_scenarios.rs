//! Scenario, adversarial, and deterministic property tests for `orion-security`.

use orion_contracts::test_util::Xoshiro256StarStar;
use orion_security::{
    AllowedHosts, AuthTransport, CorsPolicy, CredentialsMode, CspBuilder, CsrfGuard, HstsOptions,
    PermissionsPolicy, ReferrerPolicy, SecurityError, SsrfPolicy,
};

#[test]
fn cors_csrf_csp_referrer_permissions_and_hsts() {
    assert_eq!(
        CorsPolicy::new(["*"], CredentialsMode::Include),
        Err(SecurityError::InvalidUrl)
    );
    let cors = CorsPolicy::new(["https://app.example.test"], CredentialsMode::Include).expect("cors");
    assert_eq!(
        cors.evaluate_origin("https://app.example.test").expect("origin"),
        "https://app.example.test"
    );
    assert_eq!(
        cors.evaluate_origin("https://evil.example.test"),
        Err(SecurityError::UntrustedHost)
    );
    assert_eq!(
        cors.evaluate_origin("https://app.example.test\r\nX-Injected: 1"),
        Err(SecurityError::CrlfInjection)
    );

    let csrf = CsrfGuard::new(16);
 //: Bearer token bypasses CSRF, cookie auth enforces matching header token.
    csrf.verify("POST", AuthTransport::HeaderToken, None, None)
        .expect("bearer bypass");
    assert_eq!(
        csrf.verify("POST", AuthTransport::Cookie, Some("0123456789abcdef"), None),
        Err(SecurityError::CsrfRejected)
    );
    csrf.verify(
        "POST",
        AuthTransport::Cookie,
        Some("0123456789abcdef"),
        Some("0123456789abcdef"),
    )
    .expect("matching csrf");

    let csp = CspBuilder::strict()
        .directive("base-uri 'self'")
        .expect("csp")
        .build();
    assert!(csp.contains("default-src 'self'"));
    assert!(csp.contains("frame-ancestors 'none'"));

    assert_eq!(
        ReferrerPolicy::StrictOriginWhenCrossOrigin.as_header_value(),
        "strict-origin-when-cross-origin"
    );
    assert!(PermissionsPolicy::restrictive().build().contains("camera=()"));
    assert_eq!(
        HstsOptions::new(31_536_000)
            .with_subdomains()
            .with_preload()
            .format_header(),
        "max-age=31536000; includeSubDomains; preload"
    );
}

#[test]
fn ssrf_private_opt_in_keeps_metadata_blocked_and_allowed_hosts() {
    let policy = SsrfPolicy {
        allow_plain_http: true,
        allow_private_ips: true,
        allow_loopback: false,
    };
    assert!(policy.validate_url("http://10.20.1.5/rpc").is_ok());
    assert_eq!(
        policy.validate_url("http://169.254.169.254/latest/meta-data"),
        Err(SecurityError::SsrfBlocked)
    );
    assert_eq!(
        policy.validate_url("http://[::ffff:127.0.0.1]/admin"),
        Err(SecurityError::SsrfBlocked)
    );

    let hosts = AllowedHosts::new(["*.example.test"]);
    assert!(hosts.validate("api.example.test:443").is_ok());
    assert_eq!(
        hosts.validate("example.test"),
        Err(SecurityError::UntrustedHost)
    );
}

#[test]
fn security_property_1000_cases_ssrf_blocks_private_octets() {
    let mut rng = Xoshiro256StarStar::from_env_or_default(0x5EC0_0001);
    let policy = SsrfPolicy::default();
    for _ in 0..1_000 {
        let a = u8::try_from(rng.gen_u64_below(255)).unwrap_or(0);
        let b = u8::try_from(rng.gen_u64_below(255)).unwrap_or(0);
        let url_loopback = format!("http://127.0.{a}.{b}/");
        assert_eq!(policy.validate_url(&url_loopback), Err(SecurityError::SsrfBlocked));
        let url_meta = format!("http://169.254.{a}.{b}/");
        assert_eq!(policy.validate_url(&url_meta), Err(SecurityError::SsrfBlocked));
    }
}
