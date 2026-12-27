//! Strict canonical CORS origin matching, wildcard rules and PNA parity.

use orion_security::{CorsOutcome, CorsPolicy, CredentialsMode, SecurityError};

#[test]
fn exact_origins_require_scheme_host_and_normalized_port() {
    let policy = CorsPolicy::new(["https://app.example.test"], CredentialsMode::Omit).expect("policy");
    assert_eq!(policy.evaluate_origin("https://app.example.test"), Ok("https://app.example.test"));
    assert_eq!(
        policy.evaluate_origin("HTTPS://APP.EXAMPLE.TEST:443"),
        Ok("HTTPS://APP.EXAMPLE.TEST:443"),
        "case-insensitive scheme/host and default port match"
    );
    for rejected in [
        "http://app.example.test",
        "https://app.example.test:8443",
        "https://app.example.test/path",
        "https://user@app.example.test",
        "https://app.example.test?q=1",
        "https://app.example.test#frag",
        "ftp://app.example.test",
    ] {
        assert_eq!(
            policy.evaluate_origin(rejected),
            Err(SecurityError::UntrustedHost),
            "rejected {rejected:?}"
        );
    }
    assert_eq!(
        policy.evaluate_origin("https://app.example.test\r\nX: y"),
        Err(SecurityError::CrlfInjection),
        "CRLF precedence preserved"
    );
    assert_eq!(policy.evaluate_origin("https://app.example.test\n"), Err(SecurityError::CrlfInjection));
}

#[test]
fn default_ports_match_and_cross_ports_fail() {
    let policy = CorsPolicy::new(["http://app.example.test:80", "https://sec.example.test"], CredentialsMode::Omit)
        .expect("policy");
    assert!(policy.evaluate_origin("http://app.example.test").is_ok());
    assert!(policy.evaluate_origin("https://sec.example.test:443").is_ok());
    assert_eq!(
        policy.evaluate_origin("http://app.example.test:8080"),
        Err(SecurityError::UntrustedHost)
    );
    assert_eq!(
        policy.evaluate_origin("https://sec.example.test:8443"),
        Err(SecurityError::UntrustedHost)
    );
}

#[test]
fn wildcard_matches_same_scheme_port_and_excludes_apex_and_siblings() {
    let policy = CorsPolicy::new(["https://*.example.test"], CredentialsMode::Omit).expect("wildcard");
    assert!(policy.evaluate_origin("https://api.example.test").is_ok());
    assert!(policy.evaluate_origin("https://deep.api.example.test").is_ok());
    assert_eq!(
        policy.evaluate_origin("http://api.example.test"),
        Err(SecurityError::UntrustedHost),
        "scheme mismatch rejected"
    );
    assert_eq!(
        policy.evaluate_origin("https://api.example.test:8443"),
        Err(SecurityError::UntrustedHost),
        "port mismatch rejected"
    );
    assert_eq!(
        policy.evaluate_origin("https://example.test"),
        Err(SecurityError::UntrustedHost),
        "apex excluded"
    );
    assert_eq!(
        policy.evaluate_origin("https://evil-example.test"),
        Err(SecurityError::UntrustedHost),
        "label boundary enforced"
    );
    let explicit_port = CorsPolicy::new(["https://*.example.test:8443"], CredentialsMode::Omit).expect("port wildcard");
    assert!(explicit_port.evaluate_origin("https://api.example.test:8443").is_ok());
    assert_eq!(
        explicit_port.evaluate_origin("https://api.example.test"),
        Err(SecurityError::UntrustedHost)
    );
}

#[test]
fn wildcard_rejected_with_credentials_including_full_url_patterns() {
    for pattern in ["*", "https://*", "*.example.test", "https://*.example.test"] {
        assert_eq!(
            CorsPolicy::new([pattern], CredentialsMode::Include),
            Err(SecurityError::InvalidUrl),
            "pattern {pattern:?} must reject credentials"
        );
        assert!(CorsPolicy::new([pattern], CredentialsMode::Omit).is_ok(), "pattern {pattern:?} allowed without credentials");
    }
    let policy = CorsPolicy::new(["https://app.example.test"], CredentialsMode::Include).expect("credentials");
    assert_eq!(policy.evaluate_origin("https://app.example.test"), Ok("https://app.example.test"));
    assert_eq!(
        policy.evaluate_origin("https://other.example.test"),
        Err(SecurityError::UntrustedHost)
    );
}

#[test]
fn ipv6_origins_and_private_network_use_the_same_matcher() {
    let policy = CorsPolicy::new(["https://[2001:db8::1]:8443"], CredentialsMode::Omit).expect("ipv6");
    assert!(policy.evaluate_origin("https://[2001:db8::1]:8443").is_ok());
    assert_eq!(
        policy.evaluate_origin("https://[2001:db8::2]:8443"),
        Err(SecurityError::UntrustedHost)
    );
    assert!(policy.evaluate_origin("https://[2001:db8::1]").is_err());

    let pna = CorsPolicy::new(["https://app.example.test"], CredentialsMode::Omit).expect("pna");
    assert_eq!(
        pna.private_network_grant("https://app.example.test", Some("true")),
        Some(("access-control-allow-private-network", String::from("true")))
    );
    assert_eq!(pna.private_network_grant("https://app.example.test/path", Some("true")), None);
    assert_eq!(pna.private_network_grant("http://app.example.test", Some("true")), None);
    assert_eq!(pna.private_network_grant("https://app.example.test", None), None);

    let rules = pna.evaluate_origin_rules("GET", Some("https://app.example.test/path"), &[]);
    assert_eq!(rules, CorsOutcome::Denied, "preflight uses the same matcher");
}
