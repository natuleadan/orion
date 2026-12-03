//! Single-canonical-path routing: ingress normalizes once, the router matches the output.

use orion_transport_rest::{
    CachePolicy, HttpMethod, HttpPipeline, HttpRequest, PipelinePolicy, RedirectPolicy,
};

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
fn pipeline_routes_on_single_canonical_path() {
    let mut pipeline = HttpPipeline::new(
        PipelinePolicy::new().with_posture(RedirectPolicy::None, CachePolicy::NoStore),
    );
    pipeline.add_route("GET", "/admin", b"ok".to_vec());
    let host = [("Host", "api.example.com")];
    let plain = pipeline_request(HttpMethod::Get, "/admin", "", &host, 0);
    assert_eq!(pipeline.handle(&plain).status(), 200);
    // Double-encoded traversal must fail closed at ingress (400),
    // never reach the router as a decoded admin path (404).
    let smuggled = pipeline_request(HttpMethod::Get, "/%252e%252e/admin", "", &host, 0);
    assert_eq!(pipeline.handle(&smuggled).status(), 400);
    let single = pipeline_request(HttpMethod::Get, "/%2e%2e/admin", "", &host, 0);
    assert_eq!(pipeline.handle(&single).status(), 400);
    // Routing happens on the canonical output: `/a/./b` collapses to the
    // registered `/a/b` route instead of missing as a raw literal.
    pipeline.add_route("GET", "/a/b", b"ok".to_vec());
    let dotted = pipeline_request(HttpMethod::Get, "/a/./b", "", &host, 0);
    assert_eq!(pipeline.handle(&dotted).status(), 200);
}
