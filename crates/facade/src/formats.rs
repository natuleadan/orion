//! Wiring of REST content formats into the real HTTP dispatch path.

use std::collections::BTreeMap;

use orion_contracts::DomainError;
use orion_transport_rest::{
    ApiVersion, MultipartLimits, SseEvent, deprecation_headers, negotiate_version, parse_multipart,
    parse_post_sse, verify_asset_signature,
};

use crate::http_server::HttpRequest;
use crate::mux::HttpAdapterResponse;

const SUPPORTED: [ApiVersion; 2] = [ApiVersion::new(2), ApiVersion::new(3)];
const SIGNING_SECRET: &[u8] = b"orion-local-signing-key";

/// Handles versioned, multipart, `POST-SSE` and presigned asset requests.
pub fn dispatch_formats(request: &HttpRequest) -> Option<Result<HttpAdapterResponse, DomainError>> {
    if let Some(response) = dispatch_version(request) {
        return Some(response);
    }

    let content_type = request
        .headers
        .get("content-type")
        .map_or("", String::as_str);

    if content_type.starts_with("multipart/form-data") {
        let parts = match parse_multipart(&request.body, content_type, MultipartLimits::default()) {
            Ok(parts) => parts,
            Err(err) => {
                return Some(Ok(HttpAdapterResponse {
                    status: err.status_code(),
                    body: err.to_problem_json().into_bytes(),
                    headers: BTreeMap::new(),
                }));
            }
        };
        let body = format!("{{\"parts\":{}}}", parts.len()).into_bytes();
        return Some(Ok(json_response(200, body, &BTreeMap::new())));
    }

    if request.method == "POST"
        && request
            .headers
            .get("accept")
            .is_some_and(|value| value.contains("text/event-stream"))
    {
        let parsed = match parse_post_sse(&request.body, content_type, None, 64 * 1024) {
            Ok(parsed) => parsed,
            Err(err) => {
                return Some(Ok(HttpAdapterResponse {
                    status: err.status_code(),
                    body: err.to_problem_json().into_bytes(),
                    headers: BTreeMap::new(),
                }));
            }
        };
        let frame = SseEvent::data(parsed.json).with_id("0").encode();
        let headers = BTreeMap::from([(
            String::from("content-type"),
            String::from("text/event-stream"),
        )]);
        return Some(Ok(HttpAdapterResponse {
            status: 200,
            body: frame.into_bytes(),
            headers,
        }));
    }

    dispatch_asset(request)
}

fn dispatch_version(request: &HttpRequest) -> Option<Result<HttpAdapterResponse, DomainError>> {
    let header = request.headers.get("accept-version")?;
    match negotiate_version(Some(header), &SUPPORTED) {
        Ok(version) => {
            let mut response = negotiate_ok();
            if version == ApiVersion::new(2) {
                response
                    .headers
                    .extend(deprecation_headers(ApiVersion::new(2), 1_900_000_000));
            }
            Some(Ok(response))
        }
        Err(err) => Some(Ok(HttpAdapterResponse {
            status: err.status_code(),
            body: err.to_problem_json().into_bytes(),
            headers: BTreeMap::from([(
                String::from("accept-version"),
                String::from("v2, v3"),
            )]),
        })),
    }
}

fn dispatch_asset(request: &HttpRequest) -> Option<Result<HttpAdapterResponse, DomainError>> {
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
    if let Err(err) = verify_asset_signature(key, expires, &signature, SIGNING_SECRET, now_ms()) {
        return Some(Ok(HttpAdapterResponse {
            status: err.status_code(),
            body: err.to_problem_json().into_bytes(),
            headers: BTreeMap::new(),
        }));
    }
    let body = format!("{{\"asset\":\"{key}\"}}").into_bytes();
    Some(Ok(json_response(200, body, &BTreeMap::new())))
}

fn negotiate_ok() -> HttpAdapterResponse {
    json_response(200, b"{\"version\":\"ok\"}".to_vec(), &BTreeMap::new())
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

    fn request(method: &str, path: &str, headers: &[(&str, &str)], body: &[u8]) -> HttpRequest {
        HttpRequest {
            method: method.to_owned(),
            path: path.to_owned(),
            headers: headers
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
            body: body.to_vec(),
        }
    }

    #[test]
    fn version_negotiation_returns_deprecation_headers() {
        let req = request("GET", "/orders", &[("accept-version", "v2")], b"");
        let response = dispatch_formats(&req).expect("owned").expect("ok");
        assert_eq!(response.status, 200);
        assert!(response.headers.contains_key("sunset"));
        let current = request("GET", "/orders", &[("accept-version", "v3")], b"");
        let response = dispatch_formats(&current).expect("owned").expect("ok");
        assert!(!response.headers.contains_key("sunset"));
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
        let response = dispatch_formats(&malformed).expect("owned").expect("ok");
        assert_eq!(response.status, 400);

        let missing = request("GET", "/assets/report.pdf", &[], b"");
        let response = dispatch_formats(&missing).expect("owned").expect("ok");
        assert_eq!(response.status, 404);
    }

    #[test]
    fn expired_asset_signature_is_rejected() {
        let signed = orion_transport_rest::presign_asset_url(
            "report.pdf",
            "https://cdn.example.com",
            SIGNING_SECRET,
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
        let response = dispatch_formats(&req).expect("owned").expect("ok");
        assert_eq!(response.status, 404);
    }

    #[test]
    fn plain_request_is_ignored() {
        let req = request("GET", "/health", &[], b"");
        assert!(dispatch_formats(&req).is_none());
    }
}
