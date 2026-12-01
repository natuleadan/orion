//! Contract, OWASP adversarial, and corpus replay tests for `orion-transport-rest`.
use std::fs;
use std::path::Path;
use bytes::Bytes;
use orion_contracts::{CancellationToken, Constraint, MaxBytes};
use orion_resilience::RateLimiter;
use orion_transport_rest::{
    AssetStore, CachePolicy, ChunkSink, DuplicateParamPolicy, FullBody, HttpMethod, HttpPipeline,
    HttpRequest, InMemoryAssetStore, PipelinePolicy, RedirectPolicy, RestError, Router,
    WriteChunkTimeout,
    apply_rate_limit, build_pagination_link, check_header_block_limits, check_max_response_bytes,
    collect_limited, etag_matches, fuzz_parse_rest, https_redirect_location, is_ping_due,
    negotiate_accept, parse_byte_range, parse_constrained_param, parse_post_sse_authorized,
    parse_query_strict, parse_uuid_param, PostSseStream, SSE_PING, SseEvent, EventFanout,
    sse_response,
    parse_form_urlencoded, reject_smuggling, require_host, require_content_type,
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
        parse_query_strict("role=user&%72ole=admin"),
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
#[test]
fn full_body_collect_limited_enforces_cap() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("current-thread runtime")
        .block_on(async {
            let ok = collect_limited(FullBody::from_bytes(Bytes::from_static(b"hello")), 16)
                .await
                .expect("within cap");
            assert_eq!(ok.as_ref(), b"hello");
            let err = collect_limited(FullBody::from_bytes(Bytes::from_static(b"too-large")), 4)
                .await
                .expect_err("over cap");
            assert_eq!(err, RestError::PayloadLimitExceeded);
        });
}
#[test]
fn replay_frozen_rest_extractors_corpus_with_assertions() {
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
    let win_res = fs::read(dir.join("seed_05_windows_reserved.txt")).expect("win reserved");
    let s = core::str::from_utf8(&win_res).expect("utf8");
    assert!(orion_transport_rest::assets::validate_platform_asset_key(s.trim()).is_err());
}
#[test]
fn write_chunk_timeout_aborts_slow_drain() {
    assert!(!WriteChunkTimeout::new(0).should_abort(u64::MAX));
    let guard = WriteChunkTimeout::new(250);
    assert!(!guard.should_abort(0));
    assert!(!guard.should_abort(249));
    assert!(guard.should_abort(250));
    assert!(guard.should_abort(10_000));
}
#[test]
fn http11_requires_host_and_rejects_smuggling() {
    let pair = |k: &str, v: &str| (String::from(k), String::from(v));
    assert_eq!(
        require_host(&[pair("Host", "api.example.com")]),
        Ok("api.example.com")
    );
    assert_eq!(
        require_host(&[pair("host", "  ")]),
        Err(RestError::BadRequest("invalid Host header"))
    );
    assert_eq!(
        require_host(&[pair("X-Other", "1")]),
        Err(RestError::BadRequest("missing Host header"))
    );
    assert!(reject_smuggling(&[pair("Host", "a")]).is_ok());
    assert_eq!(
        reject_smuggling(&[
            pair("Content-Length", "5"),
            pair("Transfer-Encoding", "chunked")
        ]),
        Err(RestError::BadRequest(
            "clashing Content-Length and Transfer-Encoding"
        ))
    );
    assert_eq!(
        reject_smuggling(&[
            pair("Content-Length", "5"),
            pair("Content-Length", "6")
        ]),
        Err(RestError::BadRequest("divergent Content-Length values"))
    );
    assert!(reject_smuggling(&[
        pair("Content-Length", "5"),
        pair("Content-Length", "5")
    ])
    .is_ok());
}
fn pipeline_request(
    method: HttpMethod,
    path: &str,
    query: &str,
    headers: &[(&str, &str)],
    now_ms: u64,
) -> HttpRequest {
    let owned: Vec<(String, String)> = headers
        .iter()
        .map(|(k, v)| (String::from(*k), String::from(*v)))
        .collect();
    HttpRequest::new(method, path, query, &owned, b"{}", now_ms)
}
#[test]
fn pipeline_applies_guards_redirect_and_rate_limit_headers() {
    let policy = PipelinePolicy::new()
        .with_rate_limit(1, 2_000)
        .with_posture(RedirectPolicy::Https, CachePolicy::Public);
    let mut pipeline = HttpPipeline::new(policy);
    pipeline.add_route("GET", "/health", b"ok".to_vec());
    let no_host = pipeline_request(HttpMethod::Get, "/health", "", &[], 0);
    assert_eq!(pipeline.handle(&no_host).status(), 400);
    let smuggled = pipeline_request(
        HttpMethod::Get,
        "/health",
        "",
        &[
            ("Host", "api.example.com"),
            ("Content-Length", "5"),
            ("Transfer-Encoding", "chunked"),
        ],
        0,
    );
    assert_eq!(pipeline.handle(&smuggled).status(), 400);
    let polluted = pipeline_request(
        HttpMethod::Get,
        "/health",
        "role=user&role=admin",
        &[("Host", "api.example.com")],
        0,
    );
    assert_eq!(pipeline.handle(&polluted).status(), 400);
    let mutated = pipeline_request(
        HttpMethod::Post,
        "/health",
        "",
        &[("Host", "api.example.com")],
        0,
    );
    assert_eq!(pipeline.handle(&mutated).status(), 415);
    let mut overloaded: Vec<(&str, &str)> = vec![("Host", "api.example.com")];
    for idx in 0..70 {
        overloaded.push(("X-Padding", "v"));
        let _ = idx;
    }
    let blocked = pipeline_request(HttpMethod::Get, "/health", "", &overloaded, 0);
    assert_eq!(pipeline.handle(&blocked).status(), 431);
    let valid = pipeline_request(HttpMethod::Get, "/health", "v=1", &[("Host", "api.example.com")], 10);
    let redirect = pipeline.handle(&valid);
    assert_eq!(redirect.status(), 308);
    assert_eq!(
        redirect.header("location"),
        Some("https://api.example.com/health?v=1")
    );
    assert!(redirect.header("server").is_none(), "Server header must stay off");
    let limited = pipeline.handle(&valid);
    assert_eq!(limited.status(), 429);
    assert!(limited.header("ratelimit").is_some());
    assert!(limited.header("ratelimit-policy").is_some());
    assert_eq!(limited.header("retry-after"), Some("2"));
}
#[test]
fn pipeline_evaluates_304_before_gzip_and_protects_sensitive_responses() {
    let policy = PipelinePolicy::new()
        .with_max_response_bytes(1_024)
        .with_gzip_threshold(8)
        .with_posture(RedirectPolicy::None, CachePolicy::NoStore);
    let mut pipeline = HttpPipeline::new(policy);
    pipeline.add_route("GET", "/data", vec![b'a'; 512]);
    let conditional = pipeline_request(
        HttpMethod::Get,
        "/data",
        "",
        &[
            ("Host", "api.example.com"),
            ("If-None-Match", "W/\"orion-v1\""),
            ("Accept-Encoding", "gzip"),
        ],
        0,
    );
    let not_modified = pipeline.handle(&conditional);
    assert_eq!(not_modified.status(), 304);
    assert_eq!(not_modified.body(), b"");
    assert!(not_modified.header("content-encoding").is_none());
    assert_eq!(not_modified.header("cache-control"), Some("no-store"));
    let fresh = pipeline_request(
        HttpMethod::Get,
        "/data",
        "",
        &[
            ("Host", "api.example.com"),
            ("Accept-Encoding", "gzip"),
        ],
        0,
    );
    let ok = pipeline.handle(&fresh);
    assert_eq!(ok.status(), 200);
    assert_eq!(ok.header("content-encoding"), Some("gzip"));
    assert!(ok.header("vary").is_some_and(|v| v.contains("Accept-Encoding")));
    assert!(ok.header("vary").is_some_and(|v| v.contains("Authorization")));
    assert!(ok.header("server").is_none());
    pipeline.set_deprecation_link("https://docs.example.com/v2");
    let deprecated = pipeline.handle(&fresh);
    assert!(deprecated
        .header("link")
        .is_some_and(|v| v.contains("rel=\"deprecation\"")));
    assert_eq!(deprecated.header("deprecation"), Some("true"));
    let mut tiny = HttpPipeline::new(
        PipelinePolicy::new()
            .with_max_response_bytes(4)
            .with_posture(RedirectPolicy::None, CachePolicy::Public),
    );
    tiny.add_route("GET", "/data", vec![b'a'; 512]);
    assert_eq!(tiny.handle(&fresh).status(), 413);
}
#[cfg(feature = "tls")]
fn ephemeral_server_identity() -> (Vec<u8>, Vec<u8>) {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("orion-tls-ephemeral-{}-{n}", std::process::id()));
    fs::create_dir_all(&dir).expect("ephemeral tls dir");
    let config_path = dir.join("openssl.cnf");
    fs::write(
        &config_path,
        "[req]\ndistinguished_name = dn\nx509_extensions = v3_ext\nprompt = no\n[dn]\nCN = localhost\n[v3_ext]\nsubjectKeyIdentifier = hash\nauthorityKeyIdentifier = keyid:always\nbasicConstraints = CA:true\nkeyUsage = digitalSignature, keyEncipherment\nsubjectAltName = DNS:localhost, IP:127.0.0.1\n",
    )
    .expect("openssl config");
    let key_path = dir.join("key.pem");
    let cert_path = dir.join("cert.pem");
    let output = std::process::Command::new("openssl")
        .args([
            "req", "-x509", "-newkey", "rsa:2048",
            "-keyout", key_path.to_str().expect("key path utf8"),
            "-out", cert_path.to_str().expect("cert path utf8"),
            "-days", "1", "-nodes", "-config", config_path.to_str().expect("config path utf8"),
        ])
        .output()
        .expect("openssl must be available for ephemeral test identity");
    assert!(
        output.status.success(),
        "openssl identity generation failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let cert = fs::read(&cert_path).expect("ephemeral cert");
    let key = fs::read(&key_path).expect("ephemeral key");
    let _ = fs::remove_dir_all(&dir);
    (cert, key)
}

#[cfg(feature = "tls")]
#[test]
fn tls_acceptor_builds_valid_server_and_mtls_without_leaking_types() {
    use orion_transport_rest::{ServerTlsConfig, build_tls_acceptor};
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/tls");
    let (cert, key) = ephemeral_server_identity();
    let ca = fs::read(dir.join("client-ca.pem")).expect("client CA");
    let bad = ServerTlsConfig {
        cert_chain_pem: b"not a certificate".to_vec(),
        private_key_pem: b"not a key".to_vec(),
        client_ca_pem: None,
    };
    assert!(build_tls_acceptor(&bad).is_err());
    let server = ServerTlsConfig {
        cert_chain_pem: cert.clone(),
        private_key_pem: key.clone(),
        client_ca_pem: None,
    };
    assert!(build_tls_acceptor(&server).is_ok());
    let mtls = ServerTlsConfig {
        cert_chain_pem: cert,
        private_key_pem: key,
        client_ca_pem: Some(ca),
    };
    assert!(build_tls_acceptor(&mtls).is_ok());
    let bad_ca = ServerTlsConfig {
        cert_chain_pem: b"not a certificate".to_vec(),
        private_key_pem: b"not a key".to_vec(),
        client_ca_pem: Some(b"not a CA".to_vec()),
    };
    assert!(build_tls_acceptor(&bad_ca).is_err());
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
#[derive(Debug, Default)]
struct CountingSink {
    bytes: u64,
    chunks: usize,
}
impl ChunkSink for CountingSink {
    fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), RestError> {
        self.bytes += u64::try_from(chunk.len()).unwrap_or(u64::MAX);
        self.chunks += 1;
        Ok(())
    }
}
#[test]
fn strict_host_validation_form_hpp_uri_and_expect_limits() {
    assert_eq!(
        require_host(&[("Host".into(), "trusted.com@evil.com".into())]),
        Err(RestError::BadRequest("invalid Host header"))
    );
    assert_eq!(
        require_host(&[("Host".into(), "a.com\r\nX: 1".into())]),
        Err(RestError::BadRequest("invalid Host header"))
    );
    assert_eq!(
        require_host(&[("Host".into(), "a.com".into()), ("host".into(), "b.com".into())]),
        Err(RestError::BadRequest("duplicate Host header"))
    );
    assert_eq!(
        parse_form_urlencoded("role=user&role=admin", DuplicateParamPolicy::Reject),
        Err(RestError::BadRequest("duplicate form parameter rejected"))
    );
    let collected = parse_form_urlencoded("a=1&a=2&b=%41%2B", DuplicateParamPolicy::Collect)
        .expect("collect policy");
    assert_eq!(collected.get("a").map(Vec::as_slice), Some(&[String::from("1"), String::from("2")][..]));
    assert_eq!(collected.get("b").map(Vec::as_slice), Some(&[String::from("A+")][..]));
    let mut policy = HttpPipeline::new(
        PipelinePolicy::new()
            .with_request_limits(16, 8)
            .with_posture(RedirectPolicy::None, CachePolicy::Public),
    );
    policy.add_route("GET", "/x", b"ok".to_vec());
    let long_uri = pipeline_request(HttpMethod::Get, "/xxxxxxxxxxxxxxxxxxxxxxxx", "", &[("Host", "a.com")], 0);
    assert_eq!(policy.handle(&long_uri).status(), 414);
    let expect_headers: Vec<(String, String)> = [
        ("Host", "a.com"),
        ("Content-Type", "application/json"),
        ("Expect", "100-continue"),
    ]
    .into_iter()
    .map(|(k, v)| (String::from(k), String::from(v)))
    .collect();
    let expect = HttpRequest::new(
        HttpMethod::Post,
        "/x",
        "",
        &expect_headers,
        b"0123456789",
        0,
    );
    assert_eq!(policy.handle(&expect).status(), 413);
}
#[test]
fn streaming_response_budget_cuts_off_before_buffering_or_writing_every_chunk() {
    let mut pipeline = HttpPipeline::new(
        PipelinePolicy::new()
            .with_max_response_bytes(2_048)
            .with_posture(RedirectPolicy::None, CachePolicy::Public),
    );
    let request = pipeline_request(HttpMethod::Get, "/stream", "", &[("Host", "a.com")], 0);
    let mut sink = CountingSink::default();
    let response = pipeline.stream_to(
        &request,
        (0..1_000).map(|_| vec![b'x'; 1_024]),
        &mut sink,
    );
    assert_eq!(response.status(), 413);
    assert_eq!(sink.bytes, 2_048);
    assert_eq!(sink.chunks, 2);
    assert!(sink.chunks < 1_000, "runaway stream must be cut off");
    let mut accepted = CountingSink::default();
    let ok = pipeline.stream_to(&request, [vec![b'x'; 8], vec![b'y'; 8]], &mut accepted);
    assert_eq!(ok.status(), 200);
    assert_eq!(ok.header("transfer-encoding"), Some("chunked"));
    assert_eq!(accepted.bytes, 16);
    let mut redirecting = HttpPipeline::new(PipelinePolicy::new());
    let mut untouched = CountingSink::default();
    let redirect = redirecting.stream_to(&request, [vec![b'x'; 8]], &mut untouched);
    assert_eq!(redirect.status(), 308);
    assert_eq!(untouched.chunks, 0);
}
#[test]
fn strong_if_match_precedes_not_modified() {
    let mut pipeline = HttpPipeline::new(
        PipelinePolicy::new().with_posture(RedirectPolicy::None, CachePolicy::Public),
    );
    pipeline.add_route("GET", "/asset", b"ok".to_vec());
    pipeline.set_etag("\"v1\"");
    let request = pipeline_request(
        HttpMethod::Get,
        "/asset",
        "",
        &[
            ("host", "api.example.com"),
            ("if-match", "\"other\""),
            ("if-none-match", "\"v1\""),
        ],
        0,
    );
    let response = pipeline.handle(&request);
    assert_eq!(response.status(), 412);
    let matching = pipeline_request(
        HttpMethod::Get,
        "/asset",
        "",
        &[("host", "api.example.com"), ("if-match", "*")],
        0,
    );
    assert_eq!(pipeline.handle(&matching).status(), 200);
}
#[test]
fn asset_ranges_emit_206_and_416_without_breaking_suffix_or_multirange() {
    let mut store = InMemoryAssetStore::new();
    store.put("a.txt", b"0123456789".to_vec()).expect("put");
    let mut pipeline = HttpPipeline::new(PipelinePolicy::new());
    let mut serve = |headers: &[(&str, &str)]| {
        let mut all = vec![("host", "api.example.com")];
        all.extend_from_slice(headers);
        let request = pipeline_request(HttpMethod::Get, "/a.txt", "", &all, 0);
        pipeline.serve_asset(&request, "a.txt", &store)
    };
    let partial = serve(&[("range", "bytes=2-5")]);
    assert_eq!(partial.status(), 206);
    assert_eq!(partial.header("content-range"), Some("bytes 2-5/10"));
    assert_eq!(partial.header("accept-ranges"), Some("bytes"));
    let unsatisfiable = serve(&[("range", "bytes=99-100")]);
    assert_eq!(unsatisfiable.status(), 416);
    assert_eq!(unsatisfiable.header("content-range"), Some("bytes */10"));
    let suffix = serve(&[("range", "bytes=-3")]);
    assert_eq!(suffix.status(), 206);
    assert_eq!(suffix.header("content-range"), Some("bytes 7-9/10"));
    let multi = serve(&[("range", "bytes=0-1,3-4")]);
    assert_eq!(multi.status(), 400);
    let stale_if_range = serve(&[("range", "bytes=2-5"), ("if-range", "\"old\"")]);
    assert_eq!(stale_if_range.status(), 200);
}
#[test]
fn sse_stream_pings_tracks_cursor_and_cancels() {
    assert!(is_ping_due(23_000));
    assert!(!is_ping_due(22_999));
    let token = CancellationToken::new();
    let mut stream = EventFanout::new(vec![SseEvent::data("one").with_id("7")], token.clone());
    assert_eq!(stream.next_frame(0).expect("frame"), "id: 7\ndata: one\n\n");
    assert_eq!(stream.next_frame(23_000).expect("ping"), SSE_PING);
    token.cancel();
    assert_eq!(stream.next_frame(46_000), None);
    let hostile = SseEvent::data("x").with_id("a\r\nb").encode();
    assert!(!hostile.contains("a\r\nb"));
    let response = sse_response(hostile.into_bytes());
    assert_eq!(response.header("content-type"), Some("text/event-stream"));
    assert_eq!(response.header("content-encoding"), None);
}
#[test]
fn post_sse_authorization_and_content_codec_registry() {
    let authorized = parse_post_sse_authorized(b"{}", "application/json", Some("7"), 64, || Ok(()))
        .expect("authorized");
    assert_eq!(authorized.last_event_id.as_deref(), Some("7"));
    let denied = parse_post_sse_authorized(b"{}", "application/json", None, 64, || {
        Err(orion_contracts::DomainError::new(orion_contracts::ErrorKind::Unauthorized, "AUTH", "denied"))
    });
    assert!(denied.is_err());
    let mut stream = PostSseStream::new(authorized, CancellationToken::new());
    assert!(stream.next_frame().is_some());
    assert_eq!(stream.next_frame(), None);
    let codec = orion_codec::select_content_codec("text/csv").expect("csv codec");
    let expected = orion_codec::CodecValue::Csv(vec![vec![String::from("a"), String::from("b")]]);
    assert_eq!((codec.decode)(b"a,b").ok(), Some(expected));
    assert!(orion_codec::select_content_codec("application/xml").is_none());
}
