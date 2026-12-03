//! Route policies, per-host quotas, breaker/bulkhead wiring and ingress caps.

use orion_resilience::{Bulkhead, CallOutcome, TripGate};
use orion_transport_rest::{
    CachePolicy, HttpMethod, HttpPipeline, HttpRequest, PipelinePolicy, RedirectPolicy,
    RouteGroup, RoutePolicy,
};

fn request(
    method: HttpMethod,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> HttpRequest {
    HttpRequest::new(method, path, "", headers, body, 0)
}

fn host_headers(host: &str) -> Vec<(String, String)> {
    vec![(String::from("Host"), String::from(host))]
}

#[test]
fn route_policy_max_bytes_overrides_default_cap() {
    let mut pipeline = HttpPipeline::new(
        PipelinePolicy::new()
            .with_request_limits(8_192, 1_000_000)
            .with_posture(RedirectPolicy::None, CachePolicy::NoStore),
    );
    pipeline.add_route("GET", "/open", b"ok".to_vec());
    pipeline.add_route_with_policy(
        "POST",
        "/upload",
        b"ok".to_vec(),
        RoutePolicy::new().with_max_bytes(4),
    );
    let big = b"0123456789";
    let host = host_headers("api.example.com");

    // Default cap is huge: passes without per-route policy.
    let open = request(HttpMethod::Get, "/open", &host, b"{}");
    assert_eq!(pipeline.handle(&open).status(), 200);

    // Same body exceeds the per-route cap: 413 without any Expect header.
    let mut over = host.clone();
    over.push((String::from("content-length"), String::from("10")));
    over.push((String::from("content-type"), String::from("application/json")));
    let denied = request(HttpMethod::Post, "/upload", &over, big);
    assert_eq!(pipeline.handle(&denied).status(), 413);

    // Under the cap the route still serves.
    let mut under = host;
    under.push((String::from("content-length"), String::from("2")));
    under.push((String::from("content-type"), String::from("application/json")));
    let ok = request(HttpMethod::Post, "/upload", &under, b"{}");
    assert_eq!(pipeline.handle(&ok).status(), 200);
}

#[test]
fn route_group_applies_shared_policy_to_many_routes() {
    let mut pipeline = HttpPipeline::new(
        PipelinePolicy::new().with_posture(RedirectPolicy::None, CachePolicy::NoStore),
    );
    let group = RouteGroup::new("/tight", RoutePolicy::new().with_max_bytes(1));
    pipeline.register_group(
        &group,
        vec![("POST", "/a", b"a".to_vec()), ("POST", "/b", b"b".to_vec())],
    );
    let host = host_headers("api.example.com");
    let mut headers = host;
    headers.push((String::from("content-length"), String::from("9")));
    headers.push((String::from("content-type"), String::from("application/json")));
    for path in ["/tight/a", "/tight/b"] {
        let req = request(HttpMethod::Post, path, &headers, b"012345678");
        assert_eq!(pipeline.handle(&req).status(), 413, "{path} capped");
    }
}

#[test]
fn route_group_prefix_is_inherited_and_policy_shared() {
    let mut pipeline = HttpPipeline::new(
        PipelinePolicy::new().with_posture(RedirectPolicy::None, CachePolicy::NoStore),
    );
    let group = RouteGroup::new("/v1", RoutePolicy::new().with_max_bytes(1));
    pipeline.register_group(&group, vec![("GET", "/users", b"ok".to_vec())]);
    let headers = host_headers("api.example.com");
    let ok = request(HttpMethod::Get, "/v1/users", &headers, b"");
    assert_eq!(pipeline.handle(&ok).status(), 200);
    let outside = request(HttpMethod::Get, "/users", &headers, b"");
    assert_ne!(pipeline.handle(&outside).status(), 200);
}

#[test]
fn route_group_prefix_normalization_is_idempotent() {
    let mut empty = HttpPipeline::new(
        PipelinePolicy::new().with_posture(RedirectPolicy::None, CachePolicy::NoStore),
    );
    empty.register_group(&RouteGroup::new("/", RoutePolicy::new()), vec![("GET", "/a", b"1".to_vec())]);
    let headers = host_headers("api.example.com");
    assert_eq!(
        empty
            .handle(&request(HttpMethod::Get, "/a", &headers, b""))
            .status(),
        200
    );

    let mut prefixed = HttpPipeline::new(
        PipelinePolicy::new().with_posture(RedirectPolicy::None, CachePolicy::NoStore),
    );
    prefixed.register_group(
        &RouteGroup::new("/v1", RoutePolicy::new()),
        vec![("GET", "/v1/a", b"2".to_vec())],
    );
    assert_eq!(
        prefixed
            .handle(&request(HttpMethod::Get, "/v1/a", &headers, b""))
            .status(),
        200
    );
    assert_ne!(
        prefixed
            .handle(&request(HttpMethod::Get, "/v1/v1/a", &headers, b""))
            .status(),
        200
    );
}

#[test]
fn skip_paths_bypass_rate_limit_under_storm() {
    let mut pipeline = HttpPipeline::new(
        PipelinePolicy::new()
            .with_rate_limit(1, 60_000)
            .with_posture(RedirectPolicy::None, CachePolicy::NoStore),
    )
    .with_skip_path("/healthz");
    pipeline.add_route("GET", "/healthz", b"ok".to_vec());
    pipeline.add_route("GET", "/data", b"ok".to_vec());
    let host = host_headers("api.example.com");
    let storm = request(HttpMethod::Get, "/data", &host, b"{}");
    assert_eq!(pipeline.handle(&storm).status(), 200);
    let stormed = request(HttpMethod::Get, "/data", &host, b"{}");
    assert_eq!(pipeline.handle(&stormed).status(), 429);
    // Health probes stay green during the storm.
    let probe = request(HttpMethod::Get, "/healthz", &host, b"{}");
    assert_eq!(pipeline.handle(&probe).status(), 200);
}

#[test]
fn per_host_buckets_isolate_noisy_neighbors() {
    let mut pipeline = HttpPipeline::new(
        PipelinePolicy::new()
            .with_rate_limit(1, 60_000)
            .with_posture(RedirectPolicy::None, CachePolicy::NoStore),
    );
    pipeline.add_route("GET", "/data", b"ok".to_vec());
    let a = host_headers("a.example.com");
    let b = host_headers("b.example.com");
    assert_eq!(pipeline.handle(&request(HttpMethod::Get, "/data", &a, b"{}")).status(), 200);
    assert_eq!(pipeline.handle(&request(HttpMethod::Get, "/data", &a, b"{}")).status(), 429);
    assert_eq!(pipeline.handle(&request(HttpMethod::Get, "/data", &b, b"{}")).status(), 200);
}

#[test]
fn open_breaker_fails_fast_with_503() {
    let mut pipeline = HttpPipeline::new(
        PipelinePolicy::new().with_posture(RedirectPolicy::None, CachePolicy::NoStore),
    );
    pipeline.add_route("GET", "/data", b"ok".to_vec());
    let mut breaker = TripGate::new(1, 60_000);
    breaker.record_outcome(CallOutcome::ServerFailure, 0, None);
    assert_eq!(breaker.state(), orion_resilience::TripPhase::Open);
    pipeline = pipeline.with_breaker(breaker);
    let host = host_headers("api.example.com");
    let req = request(HttpMethod::Get, "/data", &host, b"{}");
    assert_eq!(pipeline.handle(&req).status(), 503);
}

#[test]
fn exhausted_bulkhead_returns_503() {
    let mut pipeline = HttpPipeline::new(
        PipelinePolicy::new().with_posture(RedirectPolicy::None, CachePolicy::NoStore),
    );
    pipeline.add_route("GET", "/data", b"ok".to_vec());
    pipeline = pipeline.with_bulkhead(Bulkhead::new(0));
    let host = host_headers("api.example.com");
    let req = request(HttpMethod::Get, "/data", &host, b"{}");
    assert_eq!(pipeline.handle(&req).status(), 503);
}

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("current-thread runtime")
        .block_on(future)
}

#[test]
fn gunzipped_ingress_inflates_within_cap_and_rejects_bombs() {
    use orion_transport_rest::{FullBody, collect_gunzipped_limited};

    let payload = orion_codec::gzip_compress(b"hello-gateway");
    let body = FullBody::from_bytes(bytes::Bytes::from(payload));
    let out = block_on(collect_gunzipped_limited(body, Some("gzip"), 1 << 20)).expect("inflate");
    assert_eq!(out.as_ref(), b"hello-gateway");

    let plain = FullBody::from_bytes(bytes::Bytes::from_static(b"plain"));
    let untouched =
        block_on(collect_gunzipped_limited(plain, None, 1 << 20)).expect("identity passthrough");
    assert_eq!(untouched.as_ref(), b"plain");

    // 100 KiB of zeros compresses tiny but inflates past a 128 B cap: fail closed.
    let big_zeros = vec![0_u8; 100_000];
    let bomb = orion_codec::gzip_compress(&big_zeros);
    assert!(bomb.len() < 1_024, "fixture must stay small");
    let bomb_body = FullBody::from_bytes(bytes::Bytes::from(bomb));
    let err = block_on(collect_gunzipped_limited(bomb_body, Some("GZIP"), 128))
        .expect_err("bomb rejected");
    assert_eq!(err, orion_transport_rest::RestError::PayloadLimitExceeded);
}
