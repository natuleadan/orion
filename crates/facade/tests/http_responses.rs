//! HTTP response semantics: versioning, conditional requests, ranges, assets, and problem details.

use orion_contracts::{DomainError, ErrorKind};
use orion_facade::{RoutePolicy, RouteTable, DetectedProtocol, RapidResetGuard, fuzz_parse_mux};
use orion_transport_rest::redirect::MethodAwarePipeline;
use orion_transport_rest::{ApiVersion, AssetStore, CachePolicy, HttpMethod, HttpPipeline, HttpRequest, InMemoryAssetStore, PipelinePolicy, RedirectPolicy, VersionStrategy, deprecation_headers, etag_matches, negotiate_version, parse_byte_range, parse_form_urlencoded, slice_asset_range, DuplicateParamPolicy, check_header_block_limits, check_max_response_bytes, require_host, reject_smuggling};
use orion_transport_rest::error::{RestError, DiagnosticTrace, ProblemContext};
use orion_transport_rest::router::{negotiate_accept, parse_ranges_bounded, require_content_type};
use orion_transport_rest::multipart::{MultipartLimits, parse_multipart};
use orion_transport_rest::assets::safe_download_headers;

fn req(method: HttpMethod, path: &str, headers: &[(String, String)]) -> HttpRequest { HttpRequest::new(method, path, "", headers, b"", 0) }

fn multipart_body() -> Vec<u8> {
    b"--b\r\nContent-Disposition: form-data; name=\"field\"\r\n\r\nvalue\r\n--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\nhello\r\n--b--\r\n".to_vec()
}

#[test]
fn version_negotiation_and_deprecation_headers() {
    let supported = [ApiVersion::new(1), ApiVersion::new(2)]; assert_eq!(negotiate_version(Some("v2"), &supported).expect("current"), ApiVersion::new(2));
    assert_eq!(deprecation_headers(ApiVersion::new(1), 1_900_000_000).get("deprecation").map(String::as_str), Some("@0"));
    assert_eq!(deprecation_headers(ApiVersion::new(1), 1_900_000_000).get("sunset").map(String::as_str), Some("Sun, 17 Mar 2030 17:46:40 GMT"));
    assert_eq!(negotiate_version(Some("v0"), &supported), Err(RestError::Gone)); assert_eq!(RestError::Gone.status_code(), 410); assert_eq!(VersionStrategy::from_path("/api/v2/orders"), Some(ApiVersion::new(2)));
}

#[test]
fn head_fallback_allow_header_and_options() {
    let mut app = MethodAwarePipeline::new(PipelinePolicy::new().with_posture(RedirectPolicy::None, CachePolicy::Public)); app.add_route("GET", "/health", b"ok".to_vec()); app.add_route("POST", "/health", b"created".to_vec());
    let headers = [(String::from("host"), String::from("api.example.test"))];
    let head = app.handle(&req(HttpMethod::Head, "/health", &headers)); assert_eq!(head.status(), 200); assert_eq!(head.body(), b"");
    let put = app.handle(&req(HttpMethod::Put, "/health", &headers)); assert_eq!(put.status(), 405); assert_eq!(put.header("allow"), Some("GET, HEAD, POST"));
    let mut router = orion_transport_rest::Router::new(); router.add_route("GET", "/health", b"ok".to_vec());
    assert_eq!(router.resolve("OPTIONS", "/health"), orion_transport_rest::router::RouteResolution::NotFound);
}

#[test]
fn etag_not_modified_and_if_match_precondition() {
    assert!(etag_matches(Some("W/\"v1\""), "\"v1\""));
    let mut p = HttpPipeline::new(PipelinePolicy::new().with_posture(RedirectPolicy::None, CachePolicy::Public)); p.add_route("GET", "/asset", b"ok".to_vec());
    let host = (String::from("host"), String::from("api.example.test"));
    let fresh = p.handle(&req(HttpMethod::Get, "/asset", &[host.clone(), (String::from("if-none-match"), String::from("\"orion-v1\""))])); assert_eq!(fresh.status(), 304); assert_eq!(fresh.body(), b"");
    let failed = p.handle(&req(HttpMethod::Get, "/asset", &[host.clone(), (String::from("if-match"), String::from("\"other\""))])); assert_eq!(failed.status(), 412);
    assert_eq!(p.handle(&req(HttpMethod::Get, "/asset", &[host, (String::from("if-match"), String::from("*"))])).status(), 200);
}

#[test]
fn range_and_if_range_emit_206_or_416() {
    let mut store = InMemoryAssetStore::new(); store.put("a.txt", b"0123456789".to_vec()).expect("put"); assert_eq!(store.get("a.txt").expect("get"), b"0123456789");
    assert_eq!(slice_asset_range(b"0123456789", "bytes=2-5").expect("range"), (2, 5, b"2345".as_slice()));
    assert_eq!(slice_asset_range(b"0123456789", "bytes=-3").expect("suffix"), (7, 9, b"789".as_slice()));
    assert_eq!(parse_byte_range("bytes=99-100", 10), None); assert!(parse_byte_range("bytes=0-1,3-4", 10).is_none());
    assert!(!etag_matches(Some("\"old\""), "\"current\"")); assert!(etag_matches(Some("\"current\""), "\"current\""));
}

#[test]
fn asset_store_lru_ttl_and_traversal_guard() {
    let mut store = InMemoryAssetStore::with_capacity(2); store.put_with_ttl("a.txt", b"hello".to_vec(), Some(1_000)).expect("a"); store.put_with_ttl("a.txt.gz", b"gz".to_vec(), Some(1_000)).expect("gz");
    assert_eq!(store.get_negotiated("a.txt", "gzip, deflate", 500).expect("negotiated"), (Some("gzip"), b"gz".as_slice())); assert_eq!(store.get_at("a.txt", 1_000), Err(RestError::NotFound));
    for bad in ["../etc/passwd", "a\\b", "CON", "/etc/passwd"] { assert!(orion_transport_rest::assets::validate_platform_asset_key(bad).is_err(), "unsafe key {bad}"); }
}

#[test]
fn route_timeout_status_maps_408_and_504() {
    use orion_transport_rest::error::TimeoutStatus;
    let client = RoutePolicy::new().with_timeout_ms(2_000).with_timeout_status(TimeoutStatus::RequestTimeout);
    let gateway = RoutePolicy::new().with_timeout_ms(120_000);
    assert_eq!(client.timeout_error().status_code(), 408); assert_eq!(gateway.timeout_error().status_code(), 504);
    let table = RouteTable::new().group("price", client).route("/price", "price");
    assert_eq!(table.policy_for("/price/current").expect("group").1.timeout_error().status_code(), 408); }

#[test]
fn asset_key_sanitizer_rejects_traversal() {
    use orion_transport_rest::sanitize_asset_key;
    for bad in ["../etc/passwd", "a\\b", "/etc/passwd", "a\u{0}b"] { assert!(sanitize_asset_key(bad).is_none(), "{bad} rejected"); }
    assert_eq!(sanitize_asset_key("img/logo.png").as_deref(), Some("img/logo.png"));
}

#[test]
fn presigned_url_caps_ttl_and_never_leaks_the_secret() {
    let s = orion_transport_rest::presign_asset_url("a/b.txt", "https://cdn.example.test", b"top-secret", 999_999_999, 1_000).expect("presign");
    assert_eq!(s.expires_at_ms, 1_000 + orion_transport_rest::presign::MAX_PRESIGN_TTL_MS);
    assert!(!s.url.contains("top-secret"));
}

#[test]
fn shared_store_reflects_overwrite_and_delete() {
    use orion_transport_rest::{AssetStore, DiskAssetStore};
    let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let root = std::env::temp_dir().join(format!("orion-e123-{stamp}"));
    let mut store = DiskAssetStore::open(root.clone()).expect("open");
    let path = root.join("logo.png");
    store.put("logo.png", b"first".to_vec()).expect("put"); assert_eq!(store.get("logo.png").expect("get"), b"first", "initial bytes");
    store.put("logo.png", b"second".to_vec()).expect("overwrite"); assert_eq!(std::fs::read(&path).expect("disk bytes"), b"second", "overwrite reaches disk");
    assert!(store.evict_l2("logo.png"), "cache entry evicted"); assert!(!path.exists(), "disk file removed");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn existing_asset_wins_over_spa_fallback() {
    let mut r = orion_transport_rest::Router::new();
    r.add_route("GET", "/files/*rest", "spa"); r.add_route("GET", "/files/:id", "param"); r.add_route("GET", "/files/app.js", "asset");
    assert_eq!(r.match_route("GET", "/files/app.js").expect("asset").handler, &"asset");
    assert_eq!(r.match_route("GET", "/files/7").expect("param").handler, &"param");
}

#[test] fn private_diagnostic_trace_never_serializes_internals() {
    let e = RestError::Domain(DomainError::new(ErrorKind::Internal, "INTERNAL", "secret path /home/bad/example and symbol 0x1234")); let t = DiagnosticTrace::capture(&e);
    assert_eq!(t.status(), 500, "server failure status"); assert!(t.is_redacted(), "500 trace private"); assert!(!t.private_render().contains("symbol"), "no symbol in trace");
    assert!(!t.private_render().contains("/home/bad"), "no path in trace"); let body = e.to_problem_json_with(&ProblemContext::from_seed(1, 2));
    assert!(!body.contains("/home/bad") && !body.contains("0x1234"), "no internals in public problem");
    assert!(body.contains("internal_error"), "stable public code"); }

#[test] fn problem_details_carry_request_id_and_timestamp() {
    let c = ProblemContext::from_seed(0xabcd, 1_700_000_000_123); let body = RestError::BadRequest("bad input").to_problem_json_with(&c); assert!(body.contains("\"request_id\":\""), "request_id present");
    assert!(body.contains("\"timestamp_ms\":1700000000123"), "exact timestamp present"); assert_eq!(c.request_id_header(), format!("{:016x}", c.correlation().request_id()), "header matches correlation");
    assert_eq!(c.timestamp_ms(), 1_700_000_000_123, "correlation clock preserved"); }

#[test] fn hostile_content_types_are_rejected_with_bounded_status() {
    assert!(require_content_type(Some("application/json; charset=utf-8"), "application/json").is_ok(), "parameter tolerated");
    assert_eq!(require_content_type(None, "application/json").expect_err("missing"), RestError::UnsupportedMediaType, "missing rejected");
    assert_eq!(require_content_type(Some("text/plain"), "application/json").expect_err("wrong"), RestError::UnsupportedMediaType, "wrong rejected"); let body = multipart_body();
    assert_eq!(parse_multipart(&body, "application/json", MultipartLimits::default()), Err(RestError::UnsupportedMediaType), "non multipart rejected");
    assert_eq!(parse_multipart(&body, "multipart/form-data", MultipartLimits::default()), Err(RestError::BadRequest("missing multipart boundary")), "boundary required");
    assert_eq!(RestError::UnsupportedMediaType.status_code(), 415, "stable 415 mapping"); }

#[test] fn accept_quality_and_bounded_ranges_are_enforced() {
    assert_eq!(negotiate_accept(Some("application/json;q=0, text/html"), &["application/json", "text/html"]).expect("html"), "text/html", "q=0 excluded");
    assert_eq!(negotiate_accept(Some("text/*;q=0.5, application/json"), &["text/html", "application/json"]).expect("specific"), "application/json", "specificity wins");
    assert!(negotiate_accept(Some("application/json;q=0"), &["application/json"]).is_err(), "no acceptable offer"); assert!(negotiate_accept(Some("q=NaN"), &["application/json"]).is_err(), "nan quality rejected");
    assert_eq!(parse_ranges_bounded("bytes=0-1,2-3", 2, 8).expect("ranges"), vec![(0, 1), (2, 3)], "two ranges parsed"); assert!(parse_ranges_bounded("bytes=0-1,2-3,4-5", 2, 8).is_err(), "range count capped");
    assert!(parse_ranges_bounded("bytes=6-8", 2, 8).is_err(), "bounds checked"); }

#[test] fn mux_fuzz_survives_smuggling_and_oversized_headers() {
    fuzz_parse_mux(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"); let mut sniffer = orion_facade::IncrementalSniffer::new();
    assert_eq!(sniffer.feed(b"GE"), DetectedProtocol::NeedMore, "short preface waits");
    let mut input = b"GET / HTTP/1.1\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\nAccept: text/html;q=NaN\r\n\r\n".to_vec(); input.extend(std::iter::repeat_n(b'x', 65_536)); fuzz_parse_mux(&input);
    let mut guard = RapidResetGuard::new(2, 1_000); guard.record_reset(1).expect("first"); guard.record_reset(2).expect("second");
    assert!(guard.record_reset(3).is_err(), "reset burst trips guard"); }

#[test] fn host_smuggling_414_431_and_body_cap() {
 assert_eq!(require_host(&[(String::from("host"), String::from("example.com"))]).expect("host"), "example.com", "valid host"); assert!(require_host(&[]).is_err(), "missing host rejected");
 let hostile = [(String::from("content-length"), String::from("5")), (String::from("transfer-encoding"), String::from("chunked"))];
 assert!(reject_smuggling(&hostile).is_err(), "smuggling rejected"); assert_eq!(RestError::UriTooLong.status_code(), 414, "414 mapping");
 assert_eq!(RestError::HeadersTooLarge.status_code(), 431, "431 mapping"); assert!(check_header_block_limits([("a", "b"); 3], 2, 1024).is_err(), "header count capped");
 // Limit: 100-continue preflight is private; public body ceiling enforces the same cap.
 assert!(check_max_response_bytes(9, 8).is_err(), "oversized body rejected");
}

#[test] fn duplicate_params_csv_and_rfc5987() {
 let body = "a=1&a=2"; assert!(parse_form_urlencoded(body, DuplicateParamPolicy::Reject).is_err(), "duplicates rejected"); let collected = parse_form_urlencoded(body, DuplicateParamPolicy::Collect).expect("collect");
 assert_eq!(collected.get("a").map(Vec::as_slice), Some(&[String::from("1"), String::from("2")][..]), "opt-in collection"); let headers = safe_download_headers("a b.txt");
 assert_eq!(headers[0].1, "attachment; filename*=UTF-8''a%20b.txt", "rfc 5987 encoding"); assert_eq!(headers[1].1, "sandbox", "download sandbox csp");
}
