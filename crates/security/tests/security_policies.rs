//! Adversarial, property, and corpus replay tests for `orion-security`.

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use orion_security::{
    AllowedHosts, ProxyTrust, SecurityError, SecurityHeadersPolicy, SsrfPolicy, fuzz_parse_ssrf,
    fuzz_parse_webhook, reject_bidi, reject_crlf, strip_untrusted_headers,
    verify_webhook_signature,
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
fn permissive_policy_never_opens_mapped_imds_or_loopback() {
    let internal = SsrfPolicy {
        allow_plain_http: true,
        allow_private_ips: true,
        allow_loopback: false,
    };
    let imds = Ipv4Addr::new(169, 254, 169, 254);
    let loopback = Ipv4Addr::LOCALHOST;
    for ip in [imds, loopback] {
        assert_eq!(
            internal.validate_ip(IpAddr::V4(ip)),
            Err(SecurityError::SsrfBlocked)
        );
        assert_eq!(
            internal.validate_ip(IpAddr::V6(ip.to_ipv6_mapped())),
            Err(SecurityError::SsrfBlocked)
        );
    }
    assert!(internal
        .validate_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))
        .is_ok());

    let local = SsrfPolicy {
        allow_loopback: true,
        ..internal
    };
    assert!(local.validate_ip(IpAddr::V4(loopback)).is_ok());
    assert_eq!(
        local.validate_ip(IpAddr::V6(imds.to_ipv6_mapped())),
        Err(SecurityError::SsrfBlocked)
    );

    for vector in [
        "::1",
        "::7f00:1",
        "2002:a9fe:a9fe::",
        "64:ff9b::a9fe:a9fe",
        "64:ff9b:1::a9fe:a9fe",
        "64:ff9b:1:0:0:0:a9fe:a9fe",
    ] {
        let ip: IpAddr = vector.parse().expect("tunnel vector");
        assert_eq!(
            internal.validate_ip(ip),
            Err(SecurityError::SsrfBlocked),
            "{vector} must not tunnel into a blocked destination"
        );
    }
    assert_eq!(
        internal.validate_url("https://[::7f00:1]/"),
        Err(SecurityError::SsrfBlocked)
    );
    assert_eq!(
        internal.validate_url("http://localhost/"),
        Err(SecurityError::SsrfBlocked)
    );
    assert!(local.validate_url("http://localhost/").is_ok());
    assert!(local.validate_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)).is_ok());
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
fn replay_frozen_ssrf_corpus_with_assertions() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/ssrf");
    let mut count = 0_usize;
    let policy = SsrfPolicy::default();
    let mut rejected = 0_usize;
    for entry in fs::read_dir(&dir).expect("corpus/ssrf").flatten() {
        if entry.path().is_file() {
            let bytes = fs::read(entry.path()).expect("seed");
            fuzz_parse_ssrf(&bytes);
            if let Ok(url) = core::str::from_utf8(&bytes)
                && policy.validate_url(url.trim()).is_err()
            {
                rejected += 1;
            }
            count += 1;
        }
    }
    assert!(count >= 4, "corpus/ssrf must have at least 4 seeds");
    assert!(rejected >= 3, "hostile SSRF seeds must be rejected");
}

#[test]
fn replay_frozen_webhook_corpus_with_hmac_assertions() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/webhook");
    let mut count = 0_usize;
    let mut accepted = 0_usize;
    let mut rejected = 0_usize;
    for entry in fs::read_dir(&dir).expect("corpus/webhook").flatten() {
        if !entry.path().is_file() {
            continue;
        }
        let bytes = fs::read(entry.path()).expect("seed");
        assert!(bytes.len() >= 64, "frozen seed is too short");
        fuzz_parse_webhook(&bytes);
        let mut tag = [0_u8; 32];
        tag.copy_from_slice(&bytes[..32]);
        if verify_webhook_signature(&bytes[32..48], None, &bytes[48..], &tag).is_ok() {
            accepted += 1;
        } else {
            rejected += 1;
        }
        count += 1;
    }
    assert!(count >= 4, "corpus/webhook must have at least 4 seeds");
    assert!(accepted >= 1, "at least one frozen HMAC must verify");
    assert!(rejected >= 2, "hostile tags must be rejected");
}

#[test]
fn webhook_hmac_rotation_and_id_dedup() {
    use orion_crypto::hmac_sha256;
    use orion_security::{WebhookIdCache, verify_webhook_signature};

    let payload = b"{\"event\":\"orders.created\"}";
    let tag = hmac_sha256(b"live-secret", payload);
    verify_webhook_signature(b"live-secret", None, payload, &tag).expect("active secret");
    assert!(verify_webhook_signature(b"wrong", None, payload, &tag).is_err());

    let prev_tag = hmac_sha256(b"old-secret", payload);
    verify_webhook_signature(b"live-secret", Some(b"old-secret"), payload, &prev_tag)
        .expect("grace secret");
    assert!(verify_webhook_signature(b"live-secret", None, payload, &prev_tag).is_err());

    let mut seen = WebhookIdCache::new(2);
    assert!(!seen.check_and_insert("wh-1"));
    assert!(seen.check_and_insert("wh-1"));
    assert!(!seen.check_and_insert("wh-2"));
    assert!(!seen.check_and_insert("wh-3"));
    assert_eq!(seen.len(), 2);
}

#[test]
fn discard_and_documentation_prefixes_and_proxy_headers() {
    let policy = SsrfPolicy::default();
    for raw in [
        "100::1",
        "100:0:0:0:ffff::1",
        "2001:db8::1",
        "2001:db8:ffff:ffff::1",
    ] {
        let address: Ipv6Addr = raw.parse().expect("ipv6");
        assert_eq!(
            policy.validate_ip(IpAddr::V6(address)),
            Err(SecurityError::SsrfBlocked)
        );
    }

    let mut headers: Vec<(String, String)> = [
        "X-Forwarded-Host",
        "X-Forwarded-Proto",
        "X-Forwarded-Port",
        "Forwarded",
        "X-Original-URL",
        "X-Rewrite-URL",
    ]
    .into_iter()
    .map(|name| (String::from(name), String::from("evil")))
    .collect();
    strip_untrusted_headers(&mut headers, ProxyTrust::Untrusted);
    assert!(headers.is_empty(), "all proxy headers must be stripped");
}
