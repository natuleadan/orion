//! Policy-driven mutation content types and header ceilings for the REST pipeline.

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
fn mutation_content_type_is_policy_driven() {
    let free = PipelinePolicy::new().with_posture(RedirectPolicy::None, CachePolicy::Public).with_mutation_content_type(None);
    let mut pipeline = HttpPipeline::new(free);
    pipeline.add_route("POST", "/health", b"ok".to_vec());
    let text_mutation = pipeline_request(
        HttpMethod::Post,
        "/health",
        "",
        &[("Host", "api.example.com"), ("Content-Type", "text/plain")],
        0,
    );
    assert_eq!(pipeline.handle(&text_mutation).status(), 200, "None disables the mutation content-type requirement");

    let text_only = PipelinePolicy::new().with_posture(RedirectPolicy::None, CachePolicy::Public).with_mutation_content_type(Some("text/plain"));
    let mut strict = HttpPipeline::new(text_only);
    strict.add_route("POST", "/health", b"ok".to_vec());
    let json_mutation = pipeline_request(
        HttpMethod::Post,
        "/health",
        "",
        &[("Host", "api.example.com"), ("Content-Type", "application/json")],
        0,
    );
    assert_eq!(strict.handle(&json_mutation).status(), 415, "json no longer satisfies a text-only policy");
}

#[test]
fn header_limits_are_policy_driven() {
    let tight = PipelinePolicy::new().with_posture(RedirectPolicy::None, CachePolicy::Public).with_header_limits(2, 8192);
    let mut pipeline = HttpPipeline::new(tight);
    pipeline.add_route("GET", "/health", b"ok".to_vec());
    let three = pipeline_request(
        HttpMethod::Get,
        "/health",
        "",
        &[("Host", "api.example.com"), ("X-One", "1"), ("X-Two", "2")],
        0,
    );
    assert_eq!(pipeline.handle(&three).status(), 431, "three headers exceed the count limit of two");

    let roomy = PipelinePolicy::new().with_posture(RedirectPolicy::None, CachePolicy::Public).with_header_limits(8, 8192);
    let mut roomy_pipeline = HttpPipeline::new(roomy);
    roomy_pipeline.add_route("GET", "/health", b"ok".to_vec());
    assert_eq!(roomy_pipeline.handle(&three).status(), 200, "raised limit admits the same request");
}

#[test]
fn query_policy_collects_last_value_and_form_limit_is_caller_supplied() {
    use orion_transport_rest::{DuplicateParamPolicy, parse_form_urlencoded_with_limit, parse_query_strict_with_policy};

    let collected = parse_query_strict_with_policy("a=1&a=2", DuplicateParamPolicy::Collect).expect("collect keeps last");
    assert_eq!(collected.get("a").map(String::as_str), Some("2"));
    assert!(parse_query_strict_with_policy("a=1&a=2", DuplicateParamPolicy::Reject).is_err(), "reject still fails on duplicates");

    let capped = parse_form_urlencoded_with_limit("a=1&b=2&c=3", DuplicateParamPolicy::Collect, 2);
    assert!(capped.is_err(), "three values exceed a limit of two");
    let roomy = parse_form_urlencoded_with_limit("a=1&b=2&c=3", DuplicateParamPolicy::Collect, 3).expect("raised limit admits");
    assert_eq!(roomy.len(), 3);
}
