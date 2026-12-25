//! Adversarial, property, and corpus replay tests for `orion-security`.

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use orion_contracts::test_util::Xoshiro256StarStar;
use orion_security::{
    AllowedHosts, AuthTransport, CsrfBody, CorsOutcome, CorsPolicy, CredentialsMode,
    ProxyTrust, SecurityError, SecurityHeadersPolicy, SsrfPolicy, TrustedCidrs, VlanSsrfPolicy,
    fuzz_parse_ssrf, fuzz_parse_webhook, is_exempt_path, issue_csrf_cookie_with_mode, CsrfCookieMode, nonce_from_entropy,
    reject_bidi, reject_crlf, strip_untrusted_headers, verify_csrf_request,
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

#[test]
fn cors_wildcard_excludes_apex_siblings_and_credentials() {
    let declared = ["https://*.example.com".to_owned()];
    let policy = CorsPolicy::new(declared, CredentialsMode::Omit).expect("wildcard");
    let requested = vec![
        "content-type".to_owned(),
        "x-unlisted".to_owned(),
    ];
    if let CorsOutcome::Allowed { headers, .. } = policy.evaluate_origin_rules(
        "GET",
        Some("https://api.example.com"),
        &requested,
    ) {
        assert_eq!(headers, vec!["content-type".to_owned()]);
    } else {
        panic!("subdomain must be allowed");
    }
    for apex in ["https://example.com", "https://evil.example.com.attacker"] {
        assert_eq!(
            policy.evaluate_origin_rules("GET", Some(apex), &requested),
            CorsOutcome::Denied,
            "{apex} must not match the wildcard"
        );
    }
    assert_eq!(
        CorsPolicy::new(["*.example.com"], CredentialsMode::Include),
        Err(SecurityError::InvalidUrl)
    );
}

#[test]
fn cors_rejects_preflight_without_origin_and_control_bytes() {
    let policy = CorsPolicy::new(["https://example.com"], CredentialsMode::Omit).expect("policy");
    let none = CorsOutcome::MethodNotAllowed;
    assert_eq!(
        policy.evaluate_origin_rules("OPTIONS", None, &[]),
        none,
        "no CORS echo without Origin"
    );
    for hostile in ["https://example.com\r\nSet-Cookie: x", "https://example.com\u{202e}"] {
        assert_eq!(
            policy.evaluate_origin_rules("GET", Some(hostile), &[]),
            CorsOutcome::Denied
        );
    }
}

#[test]
fn csrf_json_check_cookie_and_no_self_exemption() {
    let token = "0123456789abcdef";
    let ctx = |content_type: Option<&'static str>, with_tokens: bool| {
        let base = orion_security::CsrfContext::new("POST", AuthTransport::Cookie)
            .with_body(CsrfBody::Json)
            .with_content_type(content_type);
        if with_tokens {
            base.with_cookie_token(Some(token)).with_header_token(Some(token))
        } else {
            base
        }
    };
    assert!(verify_csrf_request(&ctx(Some("application/json"), true)).is_ok());
    assert_eq!(
        verify_csrf_request(&ctx(Some("text/plain"), true)),
        Err(SecurityError::CsrfRejected)
    );
    let cookie = issue_csrf_cookie_with_mode(token, CsrfCookieMode::Secure).expect("cookie");
    assert!(cookie.contains("SameSite=Strict"));
    assert!(is_exempt_path("/users/42", "/users/:id"));
    // No self-exemption: a matching route pattern does not skip verification.
    let bare = orion_security::CsrfContext::new("POST", AuthTransport::Cookie);
    assert_eq!(verify_csrf_request(&bare), Err(SecurityError::CsrfRejected));
}

#[test]
fn vlan_profile_delegates_to_baseline_table() {
    let cidrs = TrustedCidrs::try_from(["10.0.0.0/8"].as_slice()).expect("cidr");
    let policy = VlanSsrfPolicy::new(&cidrs);
    assert!(policy
        .validate_ip("10.1.2.3".parse::<IpAddr>().expect("ip"))
        .is_ok());
    assert!(policy
        .validate_ip("192.168.1.1".parse::<IpAddr>().expect("ip"))
        .is_err());
    assert!(policy
        .validate_ip("169.254.169.254".parse::<IpAddr>().expect("ip"))
        .is_err());
    assert_eq!(
        TrustedCidrs::<64>::try_from(["10.0.0.0/33"].as_slice()),
        Err(SecurityError::InvalidCidr)
    );
}

#[test]
fn owasp_headers_cover_cross_origin_and_preload() {
    let policy = SecurityHeadersPolicy {
        hsts_preload: true,
        ..SecurityHeadersPolicy::default()
    };
    let headers = policy.render_headers();
    for name in [
        "X-Content-Type-Options",
        "X-Frame-Options",
        "Cross-Origin-Opener-Policy",
        "Cross-Origin-Embedder-Policy",
        "Cross-Origin-Resource-Policy",
    ] {
        assert!(headers.iter().any(|(key, _)| key == name), "{name} missing");
    }
    assert!(headers.iter().any(|(_, value)| value.contains("preload")));
}

#[test]
fn hsts_preload_warns_at_boot_validation() {
    assert_eq!(SecurityHeadersPolicy::default().validate(), Vec::<&str>::new());
    let preload = SecurityHeadersPolicy {
        hsts_preload: true,
        ..SecurityHeadersPolicy::default()
    };
    assert_eq!(preload.validate().len(), 1);
    let short = SecurityHeadersPolicy {
        hsts_preload: true,
        hsts_max_age_secs: Some(1_000),
        ..SecurityHeadersPolicy::default()
    };
    assert_eq!(short.validate().len(), 2);
    let no_hsts = SecurityHeadersPolicy {
        hsts_max_age_secs: None,
        ..SecurityHeadersPolicy::default()
    };
    assert_eq!(no_hsts.validate(), Vec::<&str>::new());
}

#[test]
fn csp_nonce_comes_from_injected_entropy() {
    let mut source = Xoshiro256StarStar::from_seed(0x5eed_c5a0);
    let first = nonce_from_entropy(&mut source);
    let second = nonce_from_entropy(&mut source);
    assert_ne!(first, second);
    assert_eq!(first.len(), 22);
}

#[test]
fn pna_grant_is_fail_closed_and_reporting_renders() {
    use orion_security::{CorsPolicy, CredentialsMode, SecurityHeadersPolicy};
    let policy = CorsPolicy::new(["https://app.example.com"], CredentialsMode::Omit).expect("cors");
    assert_eq!(
        policy.private_network_grant("https://app.example.com", Some("true")),
        Some((
            "access-control-allow-private-network",
            String::from("true")
        ))
    );
    assert_eq!(policy.private_network_grant("https://app.example.com", None), None);
    assert_eq!(policy.private_network_grant("https://evil.example.com", Some("true")), None);
    let headers = SecurityHeadersPolicy {
        reporting_endpoints: vec![(String::from("csp"), String::from("https://r.example.com/x"))],
        ..Default::default()
    };
    let rendered = headers.render_headers();
    assert!(rendered.iter().any(|(n, v)| n == "Reporting-Endpoints" && v == "csp=\"https://r.example.com/x\""));
    assert!(rendered.iter().any(|(n, _)| n == "Strict-Transport-Security"));
}

#[test]
fn csp_profiles_separate_api_from_docs() {
    use orion_security::policies::CspProfile;
    let api = CspProfile::Api.build();
    let docs = CspProfile::Docs.build();
    assert!(api.contains("default-src 'self'"), "API stays strict");
    assert!(!api.contains("unsafe-inline"), "API forbids inline styles");
    assert!(docs.contains("unsafe-inline"), "docs renderer needs inline styles");
    assert!(docs.contains("img-src 'self' data:"), "docs allows inline images");
    assert_eq!(CspProfile::default(), CspProfile::Api);
}

#[test]
fn host_parser_adversarial_cases() {
    use orion_security::parse_host_authority;
    for bad in [
        "example.com:99999",
        "example.com:http",
        "example.com:",
        "::1",
        "[::1",
        "[::1]extra",
        "a_b.example.com",
        "-bad.example.com",
        "bad-.example.com",
        "a..b.example.com",
        ".example.com",
        "example.com..",
        "exam ple.com",
        "fe80::1%eth0",
    ] {
        assert!(parse_host_authority(bad).is_err(), "must reject: {bad}");
    }
    let long_label = format!("{}.example.com", "a".repeat(64));
    assert!(parse_host_authority(&long_label).is_err());
    let long_total = format!("{}.{}.{}.{}", "a".repeat(63), "b".repeat(63), "c".repeat(63), "d".repeat(63));
    assert!(parse_host_authority(&long_total).is_err());

    assert_eq!(
        parse_host_authority("EXAMPLE.com:8080"),
        Ok((String::from("example.com"), Some(8080)))
    );
    assert_eq!(
        parse_host_authority("[::1]:443"),
        Ok((String::from("::1"), Some(443)))
    );
    assert_eq!(
        parse_host_authority("192.168.0.1:80"),
        Ok((String::from("192.168.0.1"), Some(80)))
    );

    let hosts = AllowedHosts::try_new(["api.example.com:8443", "*.example.org"]).expect("valid patterns");
    assert!(hosts.validate("api.example.com:9999").is_ok(), "pattern port discarded");
    assert!(hosts.validate("deep.sub.example.org").is_ok());
    assert!(hosts.validate("example.org").is_err(), "wildcard excludes apex");
    assert!(AllowedHosts::try_new(["bad_host"]).is_err());
    assert!(AllowedHosts::try_new(["*"]).expect("wildcard-all").validate("anything.example").is_ok());
}

#[test]
fn webhook_replay_window_and_pii_threshold_are_caller_supplied() {
    use orion_security::{WebhookIdCache, redact_pii, redact_pii_with_min_digits};
    struct StepClock(u64);
    impl orion_contracts::MonotonicClockPort for StepClock {
        fn now_ms(&self) -> u64 { self.0 }
    }
    let mut cache = WebhookIdCache::new(4).with_replay_window_ms(10);
    assert!(!cache.check_and_insert_with_clock("id-1", &StepClock(100)).expect("first"));
    assert!(cache.check_and_insert_with_clock("id-1", &StepClock(105)).expect("within window"));
    assert!(cache.check_and_insert_with_clock("id-1", &StepClock(200)).is_err(), "stale redelivery rejected under caller window");
    assert!(redact_pii_with_min_digits("pin 1234 end", 4).contains("[REDACTED]"), "lower caller threshold redacts shorter digit runs");
    assert!(!redact_pii("pin 1234 end").contains("[REDACTED]"), "default threshold leaves short runs intact");
}
