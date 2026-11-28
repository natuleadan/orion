//! Adversarial, property, and corpus replay tests for `orion-security`.

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use orion_security::{
    AllowedHosts, ProxyTrust, SecurityError, SecurityHeadersPolicy, SsrfPolicy, fuzz_parse_ssrf,
    reject_bidi, reject_crlf, strip_untrusted_headers,
};

#[test]
fn ssrf_blocks_loopback_link_local_mapped_ipv6_ula_and_obfuscated_literals() {
    let policy = SsrfPolicy::default();

    for blocked in [
        "http://example.com/path",
        "https://localhost/admin",
        "https://127.0.0.1/secret",
        "https://0.0.0.0/status",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.1/",
        "https://172.16.0.1/",
        "https://192.168.1.1/",
        "https://[::1]/",
        "https://[::ffff:127.0.0.1]/",
        "https://[fd00::1]/",
        "https://[fe80::1]/",
        "https://[fec0::1]/",
        "https://0177.0.0.1/",
        "https://0x7f000001/",
        "https://2130706433/",
    ] {
        assert_eq!(
            policy.validate_url(blocked),
            Err(SecurityError::SsrfBlocked),
            "expected SSRF block for {blocked}"
        );
    }

    assert!(policy.validate_url("https://api.example.com/v1/items").is_ok());

    // Uniform rejection across IPv4 and IPv6-mapped IPv4 (to_ipv4_mapped / to_ipv4).
    for o in [0_u8, 10, 127, 169, 172, 192] {
        let second = match o {
            169 => 254,
            172 => 16,
            192 => 168,
            _ => 1,
        };
        let v4 = Ipv4Addr::new(o, second, 0, 1);
        let mapped: Ipv6Addr = v4.to_ipv6_mapped();
        assert_eq!(policy.validate_ip(IpAddr::V4(v4)), Err(SecurityError::SsrfBlocked));
        assert_eq!(policy.validate_ip(IpAddr::V6(mapped)), Err(SecurityError::SsrfBlocked));
    }
}

#[test]
fn allowed_hosts_crlf_bidi_strip_untrusted_and_security_headers() {
    let hosts = AllowedHosts::new(["api.example.com", "*.svc.example.com"]);
    assert!(hosts.validate("api.example.com:8443").is_ok());
    assert!(hosts.validate("v1.svc.example.com").is_ok());
    assert_eq!(hosts.validate("evil.com"), Err(SecurityError::UntrustedHost));
    assert_eq!(
        hosts.validate("api.example.com\r\nX-Injected: 1"),
        Err(SecurityError::CrlfInjection)
    );

    assert_eq!(
        reject_crlf("ok\nSet-Cookie: a=b"),
        Err(SecurityError::CrlfInjection)
    );
    assert_eq!(
        reject_bidi("file\u{202e}txt.exe"),
        Err(SecurityError::BidiForbidden)
    );

    let mut hdrs = vec![
        (String::from("X-User-ID"), String::from("admin")),
        (String::from("X-Forwarded-For"), String::from("1.2.3.4")),
        (String::from("Accept"), String::from("application/json")),
    ];
    strip_untrusted_headers(&mut hdrs, ProxyTrust::Untrusted);
    assert_eq!(hdrs.len(), 1);
    assert_eq!(hdrs[0].0, "Accept");

    let rendered = SecurityHeadersPolicy::default().render_headers();
    assert!(rendered.iter().any(|(k, v)| k == "X-Content-Type-Options" && v == "nosniff"));
    assert!(rendered.iter().any(|(k, v)| k == "X-Frame-Options" && v == "DENY"));
}

#[test]
fn replay_frozen_ssrf_corpus_without_panics() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/ssrf");
    let mut count = 0_usize;
    for entry in fs::read_dir(&dir).expect("corpus/ssrf").flatten() {
        if entry.path().is_file() {
            let bytes = fs::read(entry.path()).expect("seed");
            fuzz_parse_ssrf(&bytes);
            count += 1;
        }
    }
    assert!(count >= 4, "corpus/ssrf must have at least 4 seeds");
}
