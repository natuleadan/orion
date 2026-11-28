//! Contract, OWASP adversarial, and corpus replay tests for `orion-transport-rest`.

use std::fs;
use std::path::Path;

use bytes::Bytes;
use orion_contracts::{Constraint, MaxBytes};
use orion_resilience::RateLimiter;
use orion_transport_rest::{
    AssetStore, FullBody, InMemoryAssetStore, RestError, Router, apply_rate_limit,
    build_pagination_link, check_header_block_limits, check_max_response_bytes, collect_limited,
    etag_matches, fuzz_parse_rest, https_redirect_location, negotiate_accept, parse_byte_range,
    parse_constrained_param, parse_query_strict, parse_uuid_param, require_content_type,
    sanitize_asset_key, sanitize_csv_cell,
};

#[test]
fn router_precedence_and_strict_owasp_extractors() {
    let mut router = Router::new();
    router.add_route("GET", "/files/*rest", "wildcard");
    router.add_route("GET", "/files/:id", "param");
    router.add_route("GET", "/files/health", "exact");

    assert_eq!(router.match_route("GET", "/files/health").expect("exact").handler, &"exact");
    let p = router.match_route("GET", "/files/123").expect("param");
    assert_eq!(p.handler, &"param");
    assert_eq!(p.params.get("id").map(String::as_str), Some("123"));
    let w = router.match_route("GET", "/files/a/b/c").expect("wild");
    assert_eq!(w.handler, &"wildcard");
    assert_eq!(w.params.get("rest").map(String::as_str), Some("a/b/c"));

    // ValueTransformer 400 + HPP 400 + 415 strict + Accept q=0 + CSV formula neutralization
    assert!(parse_uuid_param("not-a-uuid").is_err());
    assert!(parse_constrained_param("  ", MaxBytes::new(32), &[Constraint::NonBlank]).is_err());
    assert_eq!(
        parse_query_strict("role=user&role=admin"),
        Err(RestError::BadRequest("duplicate query parameter rejected"))
    );
    assert_eq!(
        require_content_type(Some("text/plain"), "application/json"),
        Err(RestError::UnsupportedMediaType)
    );
    assert_eq!(
        negotiate_accept(Some("application/json;q=0, text/plain;q=0.8"), &["application/json", "text/plain"]),
        Ok("text/plain")
    );
    assert_eq!(sanitize_csv_cell("=cmd|'/C calc'!A0"), "'=cmd|'/C calc'!A0");
}

#[test]
fn etag_304_egress_caps_header_limits_traversal_and_rate_limit() {
    assert!(etag_matches(Some("W/\"abc\""), "\"abc\""));
    assert_eq!(
        check_max_response_bytes(2_000, 1_024),
        Err(RestError::PayloadLimitExceeded)
    );
    assert_eq!(
        check_header_block_limits([("a", "b"), ("c", "d")], 1, 1024),
        Err(RestError::HeadersTooLarge)
    );
    assert!(sanitize_asset_key("../etc/passwd").is_none());
    assert!(sanitize_asset_key("a\\b").is_none());
    assert_eq!(sanitize_asset_key("img/logo.png").as_deref(), Some("img/logo.png"));
    assert!(parse_byte_range("bytes=200-100", 1_000).is_none());
    assert_eq!(parse_byte_range("bytes=0-99", 1_000), Some((0, 99)));
    assert_eq!(https_redirect_location("api.example.com", "/v1"), "https://api.example.com/v1");
    assert!(build_pagination_link(Some("/p?c=2"), None).is_some());

    let mut rl = RateLimiter::new(1, 1_000);
    apply_rate_limit(&mut rl, "k", 10).expect("first");
    assert_eq!(apply_rate_limit(&mut rl, "k", 20), Err(RestError::RateLimited));
}

#[tokio::test(flavor = "current_thread")]
async fn full_body_collect_limited_enforces_cap() {
    let ok = collect_limited(FullBody::from_bytes(Bytes::from_static(b"hello")), 16)
        .await
        .expect("within cap");
    assert_eq!(ok.as_ref(), b"hello");

    let err = collect_limited(FullBody::from_bytes(Bytes::from_static(b"too-large")), 4)
        .await
        .expect_err("over cap");
    assert_eq!(err, RestError::PayloadLimitExceeded);
}

#[test]
fn replay_frozen_rest_extractors_corpus_without_panics() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/extractors");
    let mut count = 0_usize;
    for entry in fs::read_dir(&dir).expect("corpus/extractors").flatten() {
        if entry.path().is_file() {
            let bytes = fs::read(entry.path()).expect("seed");
            fuzz_parse_rest(&bytes);
            count += 1;
        }
    }
    assert!(count >= 4, "corpus/extractors must have at least 4 seeds");
}

#[test]
fn asset_store_rejects_windows_and_unix_traversal() {
    let mut store = InMemoryAssetStore::new();
    store.put("assets/app.js", b"console.log(1)".to_vec()).expect("valid put");
    assert_eq!(store.get("assets/app.js").expect("get"), b"console.log(1)");
    for bad in ["../secret", "C:\\Windows\\win.ini", "/etc/passwd", "a\\b"] {
        assert!(store.put(bad, vec![1]).is_err(), "expected traversal rejection for {bad}");
    }
}
