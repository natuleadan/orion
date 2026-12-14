#![allow(missing_docs, reason = "integration test")]

use orion_crypto::{AadBuilder, AeadCipher, SecretBytes};
use orion_security::{
    AllowedHosts, HeaderSanitize, ProxyTrust, SecurityHeadersPolicy, SsrfPolicy,
    contains_bidi_control, strip_untrusted_headers,
};

#[test]
fn owasp_headers_ssrf_bidi_and_aead_aad_enforce_isolation() {
    let policy = SecurityHeadersPolicy::default();
    let hdrs = policy.render_headers();
    let has = |k: &str| hdrs.iter().any(|(name, _)| name.eq_ignore_ascii_case(k));
    assert!(has("x-content-type-options"));
    assert!(has("x-frame-options"));
    assert!(has("cross-origin-opener-policy"));

    let hosts = AllowedHosts::new(["api.example.com"]);
    assert!(hosts.validate("api.example.com").is_ok());
    assert!(hosts.validate("evil.example.com").is_err());
    assert!(hosts.validate("api.example.com@evil.example").is_err());

    let mut forwarded = vec![
        (String::from("x-forwarded-host"), String::from("evil.com")),
        (String::from("x-original-url"), String::from("/admin")),
        (String::from("accept"), String::from("application/json")),
    ];
    strip_untrusted_headers(&mut forwarded, ProxyTrust::Untrusted);
    assert_eq!(forwarded.len(), 1);
    assert_eq!(forwarded[0].0, "accept");

    assert!(contains_bidi_control("safe-\u{202E}txt"));
    assert!(HeaderSanitize::validate_location("ok\r\nInjected: 1").is_err());

    let ssrf = SsrfPolicy::default();
    for blocked in [
        "http://169.254.169.254/latest/meta-data",
        "http://127.0.0.1:8080/admin",
        "http://0.0.0.0/",
        "http://[::ffff:127.0.0.1]/",
        "http://[64:ff9b:1::1]/",
        "http://[100::1]/",
        "http://[2001:db8::1]/",
    ] {
        assert!(ssrf.validate_url(blocked).is_err(), "must block {blocked}");
    }

    let cipher = AeadCipher::new(1, SecretBytes::new([0x42_u8; 32]));
    let mut aad_a = AadBuilder::new();
    aad_a.push_segment(b"tenant-a").expect("aad");
    aad_a.push_segment(b"row-1").expect("aad");
    let mut aad_b = AadBuilder::new();
    aad_b.push_segment(b"tenant-b").expect("aad");
    aad_b.push_segment(b"row-1").expect("aad");

    let sealed = cipher
        .seal_v1(&[7_u8; 24], aad_a.as_bytes(), b"secret-payload")
        .expect("seal");
    assert_eq!(
        cipher.open(aad_a.as_bytes(), &sealed).expect("open"),
        b"secret-payload"
    );
    assert!(
        cipher.open(aad_b.as_bytes(), &sealed).is_err(),
        "cross-tenant AAD must fail"
    );
}
