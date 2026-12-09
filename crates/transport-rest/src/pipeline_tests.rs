//! Observable egress gates for compression, `Vary`, and content length.

use super::{CachePolicy, HttpPipeline, PipelinePolicy, RedirectPolicy};
use crate::http_types::HttpRequest;
use crate::method::HttpMethod;
use crate::response::ResponseBody;

fn request(path: &str, accept: &str, if_none_match: Option<&str>) -> HttpRequest {
    let mut headers = vec![
        (String::from("host"), String::from("api.example.test")),
        (String::from("accept-encoding"), String::from("gzip")),
        (String::from("accept"), String::from(accept)),
    ];
    if let Some(value) = if_none_match {
        headers.push((String::from("if-none-match"), String::from(value)));
    }
    HttpRequest::new(HttpMethod::Get, path, "", &headers, b"", 0)
}

fn pipeline() -> HttpPipeline {
    let policy = PipelinePolicy::new()
        .with_gzip_threshold(8)
        .with_max_response_bytes(4_096)
        .with_posture(RedirectPolicy::None, CachePolicy::Public);
    let mut pipeline = HttpPipeline::new(policy);
    pipeline.add_route("GET", "/data", vec![b'a'; 512]);
    pipeline.add_route("GET", "/asset.png", vec![b'b'; 512]);
    pipeline.add_route("GET", "/tiny", vec![b'c'; 4]);
    pipeline
}

#[test]
fn compression_skips_binary_small_conditional_and_event_stream() {
    let mut pipeline = pipeline();
    let ok = pipeline.handle(&request("/data", "", None));
    assert_eq!(ok.status(), 200);
    assert_eq!(ok.header("content-encoding"), Some("gzip"));
    assert!(
        ok.header("vary")
            .is_some_and(|value| value.contains("Accept-Encoding"))
    );

    for path in ["/asset.png", "/tiny"] {
        let response = pipeline.handle(&request(path, "", None));
        assert_eq!(response.header("content-encoding"), None, "path {path}");
        assert!(
            !response
                .header("vary")
                .is_some_and(|value| value.contains("Accept-Encoding")),
            "no encoding variant for {path}"
        );
    }

    let not_modified = pipeline.handle(&request("/data", "", Some("W/\"orion-v1\"")));
    assert_eq!(not_modified.status(), 304);
    assert_eq!(not_modified.header("content-encoding"), None);
    assert!(
        !not_modified
            .header("vary")
            .is_some_and(|value| value.contains("Accept-Encoding"))
    );

    let stream = pipeline.handle(&request("/data", "text/event-stream", None));
    assert_eq!(stream.header("content-encoding"), None, "SSE stays uncompressed");
    assert!(
        stream
            .header("vary")
            .is_some_and(|value| value.contains("Accept-Encoding")),
        "SSE still advertises the negotiated encoding"
    );

    let no_content = pipeline.success_response(
        &request("/data", "", None),
        204,
        vec![b'a'; 512],
        ResponseBody::Absent,
    );
    assert_eq!(no_content.status(), 204);
    assert_eq!(no_content.header("content-encoding"), None);
}

#[test]
fn content_length_tracks_the_transmitted_body() {
    let mut pipeline = pipeline();
    let response = pipeline.handle(&request("/data", "", None));
    assert_eq!(
        response.header("content-length").map(str::to_owned),
        Some(response.body().len().to_string())
    );
    let empty = pipeline.success_response(
        &request("/tiny", "", None),
        304,
        Vec::new(),
        ResponseBody::Absent,
    );
    assert_eq!(empty.header("content-length"), Some("0"));
}
