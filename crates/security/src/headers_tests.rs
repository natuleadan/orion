use super::*;

#[test]
fn docs_ui_warns_when_cors_or_csp_is_missing() {
    let csp = "default-src 'self'";
    let configured = docs_security_warnings(&alloc::vec![String::from("https://docs.example.test")], Some(csp));
    assert!(configured.is_empty(), "configured docs UI stays silent");
    let no_origins = docs_security_warnings(&[], Some(csp));
    assert_eq!(no_origins.len(), 1, "missing CORS warns once");
    assert!(no_origins[0].contains("CORS"));
    let no_csp = docs_security_warnings(&alloc::vec![String::from("https://docs.example.test")], None);
    assert_eq!(no_csp.len(), 1, "missing CSP warns once");
    assert!(no_csp[0].contains("CSP"));
    let both = docs_security_warnings(&[], Some("  "));
    assert_eq!(both.len(), 2, "blank CSP counts as missing");
}

#[test]
fn map_strip_matches_vector_strip() {
    let mut map = alloc::collections::BTreeMap::from([
        (String::from("X-Forwarded-For"), String::from("198.51.100.1")),
        (String::from("x-real-ip"), String::from("198.51.100.2")),
        (String::from("host"), String::from("example.test")),
    ]);
    strip_untrusted_headers_map(&mut map, ProxyTrust::Untrusted);
    assert_eq!(map.len(), 1, "spoofable identity headers removed from the map");
    assert_eq!(map.get("host").map(String::as_str), Some("example.test"));
    let mut trusted = map.clone();
    trusted.insert(String::from("forwarded"), String::from("for=1.2.3.4"));
    strip_untrusted_headers_map(&mut trusted, ProxyTrust::Trusted);
    assert_eq!(trusted.len(), 2, "trusted proxies keep forwarding headers");
    let mut lookalike = alloc::collections::BTreeMap::from([
        (String::from("X-USER-ID"), String::from("mallory")),
        (String::from("x-\u{dc}ser-id"), String::from("kept")),
    ]);
    strip_untrusted_headers_map(&mut lookalike, ProxyTrust::Untrusted);
    assert_eq!(lookalike.len(), 1, "ASCII case folds, non-ASCII lookalike kept");
    assert!(lookalike.contains_key("x-\u{dc}ser-id"), "non-ASCII name is not a spoof match");
}

#[test]
fn helmet_toggles_preserve_default_bytes_and_supplement_tls() {
    let default = SecurityHeadersPolicy::default();
    let rendered = default.render_headers();
    let sts = rendered
        .iter()
        .find(|(name, _)| name == "Strict-Transport-Security")
        .expect("sts present by default");
    assert_eq!(sts.1, "max-age=31536000; includeSubDomains", "default bytes unchanged");
    assert!(!rendered.iter().any(|(name, _)| name == "Origin-Agent-Cluster"));

    let custom = SecurityHeadersPolicy {
        hsts_include_subdomains: false,
        origin_agent_cluster: true,
        ..SecurityHeadersPolicy::default()
    };
    let rendered = custom.render_headers();
    let sts = rendered
        .iter()
        .find(|(name, _)| name == "Strict-Transport-Security")
        .expect("sts present");
    assert_eq!(sts.1, "max-age=31536000", "toggle-off retires the token");
    assert!(
        rendered
            .iter()
            .any(|(name, value)| name == "Origin-Agent-Cluster" && value == "?1"),
        "opt-in cluster header emitted"
    );

    assert!(
        !default.render_headers_for_transport(TransportPosture::Plain).iter().any(|(name, _)| name == "Strict-Transport-Security"),
        "plain omits STS unless explicitly opted in"
    );
    let opted_in = SecurityHeadersPolicy {
        hsts_on_plain: true,
        hsts_include_subdomains: false,
        ..SecurityHeadersPolicy::default()
    };
    assert!(
        opted_in.render_headers_for_transport(TransportPosture::Plain).iter().any(|(name, value)| name == "Strict-Transport-Security" && value == "max-age=31536000"),
        "explicit plain opt-in emits configured HSTS"
    );
    let no_hsts = SecurityHeadersPolicy {
        hsts_max_age_secs: None,
        hsts_on_plain: true,
        ..SecurityHeadersPolicy::default()
    };
    assert!(
        !no_hsts.render_headers_for_transport(TransportPosture::Plain).iter().any(|(name, _)| name == "Strict-Transport-Security"),
        "plain never invents a max-age when none is configured"
    );
    assert!(
        no_hsts
            .render_headers_for_transport(TransportPosture::Tls)
            .iter()
            .any(|(name, value)| name == "Strict-Transport-Security" && value.contains("max-age=31536000")),
        "TLS supplements the one-year default"
    );

    let preload_without_subdomains = SecurityHeadersPolicy {
        hsts_preload: true,
        hsts_include_subdomains: false,
        ..SecurityHeadersPolicy::default()
    };
    assert!(
        preload_without_subdomains
            .validate()
            .iter()
            .any(|w| w.contains("without includeSubDomains")),
        "validate warns on preload without subdomains"
    );
}
