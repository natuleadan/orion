//! Wiring of REST content formats into the real HTTP dispatch path.

use std::collections::BTreeMap;

use orion_contracts::DomainError;
use orion_codec::{CodecValue, select_content_codec};
use orion_transport_rest::{
    MultipartLimits, SpoolStorage, SseEvent, StreamingMultipartParser, deprecation_headers,
    negotiate_accept, negotiate_version, parse_post_sse, sse_response, verify_asset_signature,
};

use crate::formats_policy::{BuiltinFormats, FormatsPolicy};
use crate::http_server::HttpRequest;
use crate::mux::HttpAdapterResponse;

fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// Authenticates before dispatching formats when an `AuthRouter` is supplied.
#[cfg(feature = "auth")]
pub fn dispatch_formats_with_auth(
    request: &HttpRequest,
    auth: Option<&orion_auth::AuthRouter>,
) -> Option<Result<HttpAdapterResponse, DomainError>> {
    dispatch_formats_with_policy(request, auth, &FormatsPolicy::legacy_builtins())
}

/// Result of API version negotiation before continuing to format or handler dispatch.
pub(crate) enum VersionOutcome {
    /// Request did not carry an API version.
    NotVersioned,
    /// Version accepted; headers must be merged onto the downstream handler response.
    Accepted(BTreeMap<String, String>),
    /// Version retired or unsupported; short-circuit immediately.
    Rejected(HttpAdapterResponse),
}

/// Resolves version headers against `policy` without short-circuiting valid versioned requests.
pub(crate) fn evaluate_version_with_policy(
    request: &HttpRequest,
    policy: &FormatsPolicy,
) -> VersionOutcome {
    if request.path.contains("/mcp") {
        return VersionOutcome::NotVersioned;
    }
    let Some(version) = crate::version_negotiation::resolve_version(request) else {
        return VersionOutcome::NotVersioned;
    };
    let supported = policy.supported_versions();
    let negotiated = if supported.is_empty() {
        version
    } else {
        let requested = version.to_string();
        match negotiate_version(Some(&requested), supported) {
            Ok(negotiated) => negotiated,
            Err(err) => {
                let allowed = supported
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                return VersionOutcome::Rejected(HttpAdapterResponse {
                    status: err.status_code(),
                    body: err.to_problem_json().into_bytes(),
                    headers: BTreeMap::from([(String::from("accept-version"), allowed)]),
                });
            }
        }
    };
    let mut headers =
        BTreeMap::from([(String::from("x-api-version"), negotiated.to_string())]);
    if let Some(&sunset) = policy.deprecated_versions().get(&negotiated) {
        headers.extend(deprecation_headers(negotiated, sunset));
    }
    VersionOutcome::Accepted(headers)
}

/// Unit-test helper using the sample `v2`/`v3` fixture policy (production [`FormatsPolicy`] accepts any `ApiVersion(u16)`).
#[cfg(test)]
pub(crate) fn evaluate_version(request: &HttpRequest) -> VersionOutcome {
    evaluate_version_with_policy(request, &FormatsPolicy::legacy_builtins())
}

fn rest_error_response(err: &orion_transport_rest::RestError) -> HttpAdapterResponse {
    HttpAdapterResponse {
        status: err.status_code(),
        body: err.to_problem_json().into_bytes(),
        headers: BTreeMap::new(),
    }
}

fn handle_multipart_spooled(request: &HttpRequest, content_type: &str) -> HttpAdapterResponse {
    let mut parser = match StreamingMultipartParser::new(content_type, MultipartLimits::default(), 64 * 1024) {
        Ok(parser) => parser,
        Err(err) => return rest_error_response(&err),
    };
    for chunk in request.body.chunks(8 * 1024) {
        if let Err(err) = parser.feed(chunk) {
            return rest_error_response(&err);
        }
    }
    let parts = match parser.finish() {
        Ok(parts) => parts,
        Err(err) => return rest_error_response(&err),
    };
    let _disk_parts = parts
        .iter()
        .filter(|part| matches!(part.storage(), SpoolStorage::Disk { .. }))
        .count();
    let body = format!("{{\"parts\":{}}}", parts.len()).into_bytes();
    json_response(200, body, &BTreeMap::new())
}

/// Handles version rejections, media-type negotiation, and opt-in built-in formats.
pub(crate) fn dispatch_formats_with_policy(
    request: &HttpRequest,
    #[cfg(feature = "auth")] auth: Option<&orion_auth::AuthRouter>,
    policy: &FormatsPolicy,
) -> Option<Result<HttpAdapterResponse, DomainError>> {
    if let VersionOutcome::Rejected(response) = evaluate_version_with_policy(request, policy) {
        return Some(Ok(response));
    }
    if !policy.accepted_media_types().is_empty() {
        let refs: Vec<&str> = policy
            .accepted_media_types()
            .iter()
            .map(String::as_str)
            .collect();
        if let Err(error) = negotiate_accept(
            request.headers.get("accept").map(String::as_str),
            &refs,
        ) {
            return Some(Ok(rest_error_response(&error)));
        }
    }
    if policy.builtin_endpoints() == BuiltinFormats::Disabled {
        return None;
    }
    #[cfg(feature = "auth")]
    if let Some(router) = auth {
        let bearer = request
            .headers
            .get("authorization")
            .and_then(|value| value.strip_prefix("Bearer "));
        let api_key = request.headers.get("x-api-key").map(String::as_str);
        let internal = request.headers.get("x-internal-token").map(String::as_str);
        if let Err(error) =
            router.authenticate(bearer, None, api_key, internal, None, now_unix_secs())
        {
            return Some(Err(DomainError::from(error)));
        }
    }
    dispatch_builtin_endpoints(request)
}

/// Handles version rejections, multipart, `POST-SSE` and presigned asset requests.
pub fn dispatch_formats(request: &HttpRequest) -> Option<Result<HttpAdapterResponse, DomainError>> {
    dispatch_formats_with_policy(
        request,
        #[cfg(feature = "auth")]
        None,
        &FormatsPolicy::legacy_builtins(),
    )
}

fn dispatch_builtin_endpoints(
    request: &HttpRequest,
) -> Option<Result<HttpAdapterResponse, DomainError>> {

    let content_type = request
        .headers
        .get("content-type")
        .map_or("", String::as_str);

    if content_type
        .split(';')
        .next()
        .is_some_and(|base| base.trim().eq_ignore_ascii_case("multipart/form-data"))
    {
        return Some(Ok(handle_multipart_spooled(request, content_type)));
    }

    if request.method == "POST"
        && request
            .headers
            .get("accept")
            .is_some_and(|value| value.contains("text/event-stream"))
    {
        let codec = select_content_codec("application/json");
        let body = codec
            .and_then(|entry| (entry.decode)(&request.body).ok())
            .map_or_else(
                || request.body.clone(),
                |value| match value {
                    CodecValue::Json(text) => text.into_bytes(),
                    other => codec.map_or_else(Vec::new, |entry| (entry.encode)(&other)),
                },
            );
        let parsed = match parse_post_sse(&body, content_type, None, 64 * 1024) {
            Ok(parsed) => parsed,
            Err(err) => return Some(Ok(rest_error_response(&err))),
        };
        let frame = SseEvent::data(parsed.json).with_id("0").encode();
        let sse = sse_response(frame.into_bytes());
        let headers = BTreeMap::from([(
            String::from("content-type"),
            String::from("text/event-stream"),
        )]);
        return Some(Ok(HttpAdapterResponse {
            status: sse.status(),
            body: sse.body().to_vec(),
            headers,
        }));
    }

    dispatch_asset(request)
}

fn dispatch_asset(request: &HttpRequest) -> Option<Result<HttpAdapterResponse, DomainError>> {
    let secret = std::env::var("ORION_ASSET_SIGNING_SECRET")
        .ok()
        .filter(|value| !value.is_empty())
        .map(String::into_bytes);
    dispatch_asset_with_secret(request, secret.as_deref())
}

fn dispatch_asset_with_secret(
    request: &HttpRequest,
    secret: Option<&[u8]>,
) -> Option<Result<HttpAdapterResponse, DomainError>> {
    if !request.path.starts_with("/assets/") {
        return None;
    }
    let (_, query) = request.path.split_once('?').unwrap_or((&request.path, ""));
    if query.is_empty() {
        return Some(Ok(HttpAdapterResponse {
            status: 404,
            body: b"{\"error\":\"not found\"}".to_vec(),
            headers: BTreeMap::new(),
        }));
    }
    let mut expires = 0_u64;
    let mut signature = String::new();
    for pair in query.split('&') {
        let mut kv = pair.split('=');
        match kv.next().unwrap_or("") {
            "expires" => {
                expires = kv.next().unwrap_or("0").parse().unwrap_or(0);
            }
            "sig" => {
                signature.clear();
                signature.push_str(kv.next().unwrap_or(""));
            }
            _ => {}
        }
    }
    let key = request
        .path
        .trim_start_matches("/assets/")
        .split('?')
        .next()
        .unwrap_or("");
    let Some(secret) = secret else {
        return Some(Ok(HttpAdapterResponse {
            status: 401,
            body: b"{\"error\":\"unauthorized\"}".to_vec(),
            headers: BTreeMap::new(),
        }));
    };
    if let Err(err) = verify_asset_signature(key, expires, &signature, secret, now_ms()) {
        return Some(Ok(rest_error_response(&err)));
    }
    let body = format!("{{\"asset\":\"{key}\"}}").into_bytes();
    Some(Ok(json_response(200, body, &BTreeMap::new())))
}

fn json_response(
    status: u16,
    body: Vec<u8>,
    extra: &BTreeMap<String, String>,
) -> HttpAdapterResponse {
    let mut headers = extra.clone();
    headers.insert(String::from("content-type"), String::from("application/json"));
    HttpAdapterResponse {
        status,
        body,
        headers,
    }
}

fn now_ms() -> u64 {
    u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
    )
    .unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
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
}
