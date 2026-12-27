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
use orion_mux::mux::HttpAdapterResponse;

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
    dispatch_formats_with_policy(request, auth, &FormatsPolicy::sample_fixture_policy())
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
    evaluate_version_with_policy(request, &FormatsPolicy::sample_fixture_policy())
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

/// Appends `Accept` to the response `Vary` header without duplicating tokens.
pub(crate) fn append_vary_accept(headers: &mut BTreeMap<String, String>) {
    if let Some((_, existing)) = headers
        .iter_mut()
        .find(|(key, _)| key.eq_ignore_ascii_case("vary"))
    {
        if !existing
            .split(',')
            .any(|token| token.trim().eq_ignore_ascii_case("accept"))
        {
            existing.push_str(", Accept");
        }
        return;
    }
    headers.insert(String::from("vary"), String::from("Accept"));
}

/// Handles version rejections, media-type negotiation, and opt-in built-in formats.
pub(crate) fn dispatch_formats_with_policy(
    request: &HttpRequest,
    #[cfg(feature = "auth")] auth: Option<&orion_auth::AuthRouter>,
    policy: &FormatsPolicy,
) -> Option<Result<HttpAdapterResponse, DomainError>> {
    let vary = !policy.accepted_media_types().is_empty();
    let result = dispatch_formats_inner(
        request,
        #[cfg(feature = "auth")]
        auth,
        policy,
    );
    match result {
        Some(Ok(mut response)) if vary => {
            append_vary_accept(&mut response.headers);
            Some(Ok(response))
        }
        other => other,
    }
}

fn dispatch_formats_inner(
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
            .and_then(|v| crate::pipeline_auth::bearer_scheme_token(v));
        let api_key = request.headers.get("x-api-key").map(String::as_str);
        let internal = request.headers.get("x-internal-token").map(String::as_str);
        let basic = request
            .headers
            .get("authorization")
            .map(String::as_str)
            .filter(|value| value.split_once(' ').is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("basic")));
        if let Err(error) =
            router.authenticate_with_basic(bearer, None, api_key, internal, None, basic, now_unix_secs())
        {
            let domain_error = DomainError::from(error);
            if basic.is_some() {
                let mut headers = BTreeMap::from([
                    (String::from("content-type"), String::from("application/problem+json")),
                    (String::from("cache-control"), String::from("no-store")),
                    (String::from("vary"), String::from("Authorization")),
                ]);
                if let Some(challenge) = orion_auth::basic_challenge(router.basic_realm()) {
                    headers.insert(String::from("www-authenticate"), challenge);
                }
                return Some(Ok(orion_mux::mux::HttpAdapterResponse {
                    status: 401,
                    body: crate::http_dispatch::error_body(&domain_error),
                    headers,
                }));
            }
            return Some(Err(domain_error));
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
        &FormatsPolicy::sample_fixture_policy(),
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
#[path = "formats_tests.rs"]
mod tests;
