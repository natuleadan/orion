//! Path-parameter percent decoding with strict malformed-input rejection.

use orion_transport_rest::router::{RouteResolution, Router};
use orion_transport_rest::RestError;

#[test]
fn percent_decoded_path_params_without_plus_translation() {
    let mut router = Router::new();
    router.add_route("GET", "/users/:id", 1_u8);
    let matched = router
        .match_route_checked("GET", "/users/a%20b")
        .expect("valid escape")
        .expect("route matched");
    assert_eq!(matched.params.get("id").map(String::as_str), Some("a b"), "space decoded");
    let plus = router
        .match_route_checked("GET", "/users/a+b")
        .expect("valid literal plus")
        .expect("route matched");
    assert_eq!(plus.params.get("id").map(String::as_str), Some("a+b"), "plus stays literal in paths");
}

#[test]
fn malformed_or_non_utf8_path_params_are_bad_requests() {
    let mut router = Router::new();
    router.add_route("GET", "/users/:id", 1_u8);
    assert!(matches!(router.match_route_checked("GET", "/users/%zz"), Err(RestError::BadRequest(_))), "malformed escape rejected");
    assert!(matches!(router.match_route_checked("GET", "/users/%ff"), Err(RestError::BadRequest(_))), "invalid utf8 rejected");
    assert_eq!(router.resolve("GET", "/users/%zz"), RouteResolution::BadRequest, "resolve flags bad request");
    assert_eq!(router.resolve("POST", "/users/%ff"), RouteResolution::BadRequest, "any matching pattern surfaces decoding error");
    assert_eq!(router.resolve("GET", "/other"), RouteResolution::NotFound, "unrelated path stays not found");
}


#[test]
fn wildcard_keeps_exact_path_and_pipeline_rejects_invalid_utf8_with_400() {
    use orion_transport_rest::{HttpMethod, HttpPipeline, HttpRequest, PipelinePolicy};
    let mut router = Router::new();
    router.add_route("GET", "/files/*rest", 1_u8);
    let matched = router
        .match_route_checked("GET", "/files/a%20b/c")
        .expect("wildcard valid")
        .expect("wildcard matched");
    assert_eq!(matched.params.get("rest").map(String::as_str), Some("a b/c"), "wildcard segments decode like params");
    let mut pipeline = HttpPipeline::new(PipelinePolicy::new());
    let host = [(String::from("host"), String::from("example.test"))];
    let control = HttpRequest::new(HttpMethod::Get, "/users/abc", "", &host, b"", 0);
    assert_ne!(pipeline.handle(&control).status(), 400, "control path is not rejected as bad encoding");
    for bad in ["/users/%ff", "/users/%c3%28"] {
        let request = HttpRequest::new(HttpMethod::Get, bad, "", &host, b"", 0);
        let response = pipeline.handle(&request);
        assert_eq!(response.status(), 400, "pipeline rejects invalid utf8 path {bad}");
    }
}
