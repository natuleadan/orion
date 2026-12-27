use super::*;

const TEST_SIGNING_SECRET: &[u8] = b"orion-test-signing-key";

fn request(method: &str, path: &str, headers: &[(&str, &str)], body: &[u8]) -> HttpRequest {
    HttpRequest {
        method: method.to_owned(),
        path: path.to_owned(),
        headers: headers
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
        body: body.to_vec(),
        is_http2: false,
    }
}

#[test]
fn version_negotiation_returns_deprecation_headers() {
    let req = request("GET", "/orders", &[("accept-version", "v2")], b"");
    assert!(dispatch_formats(&req).is_none(), "valid versioned request must flow through to handler");
    let VersionOutcome::Accepted(headers) = evaluate_version(&req) else {
        panic!("expected accepted version headers");
    };
    assert_eq!(headers.get("x-api-version").map(String::as_str), Some("v2"));
    assert!(headers.contains_key("sunset"));

    let current = request("GET", "/orders", &[("accept-version", "v3")], b"");
    assert!(dispatch_formats(&current).is_none());
    let VersionOutcome::Accepted(current_headers) = evaluate_version(&current) else {
        panic!("expected accepted v3");
    };
    assert_eq!(current_headers.get("x-api-version").map(String::as_str), Some("v3"));
    assert!(!current_headers.contains_key("sunset"));
}

#[test]
fn retired_version_returns_gone() {
    let req = request("GET", "/orders", &[("accept-version", "1")], b"");
    let response = dispatch_formats(&req).expect("owned").expect("ok");
    assert_eq!(response.status, 410);
}

#[test]
fn multipart_request_is_parsed() {
    let body = b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--b--\r\n";
    let req = request(
        "POST",
        "/upload",
        &[("content-type", "multipart/form-data; boundary=b")],
        body,
    );
    let response = dispatch_formats(&req).expect("owned").expect("ok");
    assert_eq!(response.status, 200);
    assert_eq!(response.body, b"{\"parts\":1}");
}

#[test]
fn multipart_large_file_is_parsed_via_streaming_spool() {
    let mut body = Vec::from(&b"--b\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"big.bin\"\r\n\r\n"[..]);
    body.extend(vec![b'X'; 70 * 1024]);
    body.extend_from_slice(b"\r\n--b--\r\n");
    let req = request(
        "POST",
        "/upload",
        &[("content-type", "multipart/form-data; boundary=b")],
        &body,
    );
    let response = dispatch_formats(&req).expect("owned").expect("ok");
    assert_eq!(response.status, 200);
    assert_eq!(response.body, b"{\"parts\":1}");
}

#[test]
fn post_sse_emits_event_stream() {
    let req = request(
        "POST",
        "/stream",
        &[
            ("content-type", "application/json"),
            ("accept", "text/event-stream"),
        ],
        b"{\"x\":1}",
    );
    let response = dispatch_formats(&req).expect("owned").expect("ok");
    assert_eq!(response.status, 200);
    assert_eq!(
        response.headers.get("content-type").map(String::as_str),
        Some("text/event-stream")
    );
    assert!(String::from_utf8_lossy(&response.body).contains("data: {\"x\":1}"));
}

#[test]
fn unsigned_asset_is_rejected() {
    let malformed = request("GET", "/assets/report.pdf?expires=1&sig=bad", &[], b"");
    let response = dispatch_asset_with_secret(&malformed, Some(TEST_SIGNING_SECRET))
        .expect("owned")
        .expect("ok");
    assert_eq!(response.status, 400);

    let missing = request("GET", "/assets/report.pdf", &[], b"");
    let response = dispatch_asset_with_secret(&missing, Some(TEST_SIGNING_SECRET))
        .expect("owned")
        .expect("ok");
    assert_eq!(response.status, 404);
}

#[test]
fn expired_asset_signature_is_rejected() {
    let signed = orion_transport_rest::presign_asset_url(
        "report.pdf",
        "https://cdn.example.com",
        TEST_SIGNING_SECRET,
        1,
        1_000,
    )
    .expect("signed");
    let query = signed.url.split('?').nth(1).expect("query");
    let req = request(
        "GET",
        &format!("/assets/report.pdf?{query}"),
        &[],
        b"",
    );
    let response = dispatch_asset_with_secret(&req, Some(TEST_SIGNING_SECRET))
        .expect("owned")
        .expect("ok");
    assert_eq!(response.status, 404);
}

#[test]
fn asset_without_configured_secret_fails_closed() {
    let signed = orion_transport_rest::presign_asset_url(
        "report.pdf",
        "https://cdn.example.com",
        TEST_SIGNING_SECRET,
        999_999_999,
        1_000,
    )
    .expect("signed");
    let query = signed.url.split('?').nth(1).expect("query");
    let req = request(
        "GET",
        &format!("/assets/report.pdf?{query}"),
        &[],
        b"",
    );
    let response = dispatch_asset_with_secret(&req, None)
        .expect("owned")
        .expect("ok");
    assert_eq!(response.status, 401);
}

#[cfg(feature = "auth")]
#[test]
fn auth_router_denies_post_sse_before_parse() {
    use orion_auth::{AuthRouter, CredentialSource};

    let router = AuthRouter::new(vec![CredentialSource::ApiKey]);
    let req = request(
        "POST",
        "/events",
        &[
            ("accept", "text/event-stream"),
            ("content-type", "application/json"),
        ],
        b"{}",
    );
    let result = dispatch_formats_with_auth(&req, Some(&router)).expect("auth response");
    assert!(result.is_err());
}

#[test]
fn unacceptable_accept_returns_406() {
    let req = request("GET", "/health", &[("accept", "application/xml")], b"");
    let response = dispatch_formats(&req).expect("negotiated").expect("response");
    assert_eq!(response.status, 406);
}

#[test]
fn plain_request_is_ignored() {
    let req = request("GET", "/health", &[], b"");
    assert!(dispatch_formats(&req).is_none());
}

#[test]
fn version_negotiation_covers_media_type_and_path() {
    let med_v1 = request("GET", "/orders", &[("accept", "application/json; version=v1")], b"");
    assert_eq!(dispatch_formats(&med_v1).expect("owned").expect("response").status, 410);
    let med_v4 = request("GET", "/orders", &[("accept", "application/json; version=v4")], b"");
    assert_eq!(dispatch_formats(&med_v4).expect("owned").expect("response").status, 406);
    let path_v2 = request("GET", "/v2/orders", &[], b"");
    let VersionOutcome::Accepted(headers) = evaluate_version(&path_v2) else {
        panic!("path version accepted");
    };
    assert_eq!(headers.get("x-api-version").map(String::as_str), Some("v2"));
}

#[test]
fn format_rejection_adds_vary_accept_and_merges_existing_tokens() {
    let req = request("GET", "/health", &[("accept", "application/xml")], b"");
    let response = dispatch_formats(&req).expect("negotiated").expect("response");
    assert_eq!(response.status, 406);
    assert_eq!(
        response.headers.get("vary").map(String::as_str),
        Some("Accept"),
        "format rejection advertises Vary: Accept"
    );
    let mut headers = BTreeMap::from([(String::from("Vary"), String::from("Origin"))]);
    append_vary_accept(&mut headers);
    assert_eq!(headers.get("Vary").map(String::as_str), Some("Origin, Accept"), "merges without duplicate key");
    append_vary_accept(&mut headers);
    assert_eq!(headers.get("Vary").map(String::as_str), Some("Origin, Accept"), "idempotent token merge");
}
