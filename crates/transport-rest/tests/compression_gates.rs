//! Egress compression gates: conditional requests win before gzip, and `Vary` is emitted on 200.

use orion_transport_rest::{
    CachePolicy, HttpMethod, HttpPipeline, HttpRequest, PipelinePolicy, RedirectPolicy,
};

fn request(method: HttpMethod, path: &str, headers: &[(&str, &str)]) -> HttpRequest {
    let owned: Vec<(String, String)> = headers
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect();
    HttpRequest::new(method, path, "", &owned, b"{}", 0)
}

#[test]
fn conditional_response_precedes_gzip_and_vary_is_added_on_ok() {
    let policy = PipelinePolicy::new()
        .with_max_response_bytes(1_024)
        .with_gzip_threshold(8)
        .with_posture(RedirectPolicy::None, CachePolicy::NoStore);
    let mut pipeline = HttpPipeline::new(policy);
    pipeline.add_route("GET", "/data", vec![b'a'; 512]);

    let conditional = request(
        HttpMethod::Get,
        "/data",
        &[
            ("Host", "api.example.com"),
            ("If-None-Match", "W/\"orion-v1\""),
            ("Accept-Encoding", "gzip"),
        ],
    );
    let not_modified = pipeline.handle(&conditional);
    assert_eq!(not_modified.status(), 304);
    assert_eq!(not_modified.body(), b"");
    assert!(not_modified.header("content-encoding").is_none());

    let fresh = request(
        HttpMethod::Get,
        "/data",
        &[
            ("Host", "api.example.com"),
            ("Accept-Encoding", "gzip"),
        ],
    );
    let ok = pipeline.handle(&fresh);
    assert_eq!(ok.status(), 200);
    assert_eq!(ok.header("content-encoding"), Some("gzip"));
    assert!(
        ok.header("vary")
            .is_some_and(|value| value.contains("Accept-Encoding")),
        "Vary must advertise the negotiated encoding"
    );
}
