//! Correlation headers, auth challenge headers and problem-details bodies.

use std::collections::BTreeMap;

use orion_contracts::{DomainError, ErrorKind};
use orion_security::HeaderSanitize;

/// Joins a generated response-time value into the headers. The
/// list-valued `server-timing` header keeps both the handler entry
/// and the generated total (joined with the list separator); other
/// response-time headers keep the handler value when one is set.
pub(crate) fn join_list_header(headers: &mut BTreeMap<String, String>, name: &str, value: &str) {
    if name.eq_ignore_ascii_case("server-timing")
        && let Some((_, existing)) = headers.iter_mut().find(|(key, _)| key.eq_ignore_ascii_case(name))
    {
        *existing = format!("{existing}, {value}");
        return;
    }
    headers.entry(String::from(name)).or_insert_with(|| String::from(value));
}

/// Marks the response cache-private: removes any `public`
/// directive from an existing `Cache-Control` value and adds a
/// bare `private` unless `no-store` or a bare `private` already
/// covers the response. An unparseable (unbalanced-quote) value
/// is replaced by a bare `private`.
pub(crate) fn mark_cache_control_private(headers: &mut BTreeMap<String, String>) {
    match headers.iter_mut().find(|(key, _)| key.eq_ignore_ascii_case("cache-control")) {
        Some((_, existing)) => *existing = privatized_cache_control_value(existing),
        None => {
            headers.insert(String::from("cache-control"), String::from("private"));
        }
    }
}

fn privatized_cache_control_value(value: &str) -> String {
    let (directives, well_formed) = split_cache_directives(value);
    if !well_formed {
        return String::from("private");
    }
    let mut kept: Vec<String> = Vec::new();
    let mut covered = false;
    for directive in directives {
        let token = directive.split('=').next().unwrap_or("").trim();
        if token.eq_ignore_ascii_case("public") {
            continue;
        }
        if directive.trim().eq_ignore_ascii_case("no-store") || directive.trim().eq_ignore_ascii_case("private") {
            covered = true;
        }
        kept.push(directive);
    }
    if !covered {
        kept.push(String::from("private"));
    }
    kept.join(", ")
}

fn split_cache_directives(value: &str) -> (Vec<String>, bool) {
    let mut directives = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut escaped = false;
    for ch in value.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => {
                current.push(ch);
                escaped = true;
            }
            '"' => {
                in_quotes = !in_quotes;
                current.push(ch);
            }
            ',' if !in_quotes => {
                let trimmed = current.trim();
                if !trimmed.is_empty() {
                    directives.push(String::from(trimmed));
                }
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    let trimmed = current.trim();
    if !trimmed.is_empty() {
        directives.push(String::from(trimmed));
    }
    (directives, !in_quotes)
}

/// Removes the internal early-hints metadata entry (any casing)
/// from finished headers, returning its raw value when present.
pub(crate) fn take_early_hints(headers: &mut BTreeMap<String, String>) -> Option<String> {
    let key = headers.keys().find(|key| key.eq_ignore_ascii_case(crate::respond::EARLY_HINTS_KEY))?.clone();
    headers.remove(&key)
}

pub(crate) fn correlation_headers(request_id: &str, timestamp_ms: u64) -> BTreeMap<String, String> { BTreeMap::from([(String::from("x-request-id"), HeaderSanitize::sanitize_component(request_id)), (String::from("x-request-timestamp"), timestamp_ms.to_string())]) }

/// Merges rendered security headers case-insensitively, preserving existing
/// route-level values and normalizing inserted keys to lowercase.
pub(crate) fn merge_security_headers(
    extra: &mut BTreeMap<String, String>,
    headers: &[(String, String)],
) {
    for (name, value) in headers {
        if !extra.keys().any(|existing| existing.eq_ignore_ascii_case(name)) {
            extra.insert(name.to_ascii_lowercase(), value.clone());
        }
    }
}

/// Challenge headers for a 401 response, per the policies' challenge mode.
///
/// Legacy mode emits the RFC 7617 `Basic` challenge only when the request
/// actually presented Basic credentials; the Bearer/ApiKey modes always
/// challenge with their scheme. The realm is revalidated at emission time
/// via [`orion_auth::auth_challenge`]. Empty for every other response.
pub(crate) fn auth_challenge_headers(
    mode: crate::route_policies::AuthChallengeMode,
    realm: Option<&str>,
    headers: &BTreeMap<String, String>,
    status: u16,
    extras: &crate::route_policies::ChallengeExtrasOwned,
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if status != 401 {
        return out;
    }
    let Some(realm) = realm else {
        return out;
    };
    let is_basic = headers
        .get("authorization")
        .is_some_and(|v| v.split_once(' ').is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("basic")));
    let scheme = match mode {
        crate::route_policies::AuthChallengeMode::PresentedBasicOnly => {
            if !is_basic {
                return out;
            }
            "Basic"
        }
        crate::route_policies::AuthChallengeMode::BearerRealm => "Bearer",
        crate::route_policies::AuthChallengeMode::ApiKeyRealm => "ApiKey",
    };
    let Some(challenge) = format_auth_challenge(scheme, realm, headers, extras) else {
        return out;
    };
    let mut challenges = vec![challenge];
    for additional in &extras.additional_schemes {
        if additional.eq_ignore_ascii_case(scheme) {
            continue;
        }
        if let Some(extra_challenge) = format_auth_challenge(additional, realm, headers, extras) {
            challenges.push(extra_challenge);
        }
    }
    out.insert(String::from("www-authenticate"), challenges.join(", "));
    out.insert(String::from("cache-control"), String::from("no-store"));
    out.insert(String::from("vary"), String::from("Authorization"));
    out
}

#[derive(Clone, Copy)]
enum BacktraceMode {
    Debug,
    Release,
}

fn backtrace_json_field(err: &DomainError, mode: BacktraceMode) -> String {
    match mode {
        BacktraceMode::Debug => err.backtrace().map_or_else(String::new, |trace| format!(",\"backtrace\":\"{}\"", orion_security::escape_json_string(trace))),
        BacktraceMode::Release => String::new(),
    }
}

fn format_error_json(err: &DomainError, correlation: Option<(&str, u64)>) -> Vec<u8> {
    let status = err.kind().http_status();
    let (title, detail, code) = if status >= 500 {
        ("Internal Server Error", "internal server error", "internal_error")
    } else {
        ("Domain Error", err.message(), err.code())
    };
    let title = orion_security::escape_json_string(title);
    let detail = orion_security::escape_json_string(&HeaderSanitize::sanitize_component_cow(detail));
    let code = orion_security::escape_json_string(&HeaderSanitize::sanitize_component_cow(code));
    let corr_part = match correlation {
        Some((request_id, ts_ms)) => {
            let req_id = orion_security::escape_json_string(&HeaderSanitize::sanitize_component_cow(request_id));
            format!(",\"request_id\":\"{req_id}\",\"timestamp_ms\":{ts_ms}")
        }
        None => String::new(),
    };
    let backtrace_part = backtrace_json_field(err, if cfg!(debug_assertions) { BacktraceMode::Debug } else { BacktraceMode::Release });
    format!("{{\"type\":\"about:blank\",\"title\":\"{title}\",\"status\":{status},\"detail\":\"{detail}\",\"code\":\"{code}\"{corr_part}{backtrace_part}}}").into_bytes()
}
pub(crate) fn error_body_correlated(err: &DomainError, request_id: &str, timestamp_ms: u64) -> Vec<u8> {
    format_error_json(err, Some((request_id, timestamp_ms)))
}
pub(crate) fn error_body(err: &DomainError) -> Vec<u8> { format_error_json(err, None) }
pub(crate) fn internal(message: &'static str) -> DomainError { DomainError::new(ErrorKind::Unavailable, "HTTP_SERVER", message) }

/// Response-time header for a finish site, computed from `started` before
/// the head is written. `None` in `Off` mode.
pub(crate) fn response_time_header(
    mode: orion_contracts::ResponseTimeHeaderMode,
    started: std::time::Instant,
) -> Option<(&'static str, String)> {
    match mode {
        orion_contracts::ResponseTimeHeaderMode::XResponseTime => Some((
            "x-response-time",
            format!("{}ms", started.elapsed().as_millis()),
        )),
        orion_contracts::ResponseTimeHeaderMode::ServerTiming => {
            let micros = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
            Some((
                "server-timing",
                format!("total;dur={}.{}", micros / 1000, (micros % 1000) / 100),
            ))
        }
        _ => None,
    }
}

/// Server-owned client IP for downstream consumers (proxy adapters):
/// computed from the trusted-peer walk and written over any inbound
/// `x-real-ip` so no client-supplied value survives into dispatch.
pub(crate) fn inject_server_real_ip(
    request: &mut crate::http_server::HttpRequest,
    peer: std::net::SocketAddr,
    policies: &crate::route_policies::RoutePolicies,
    trusted_uds: TrustedUds,
) {
    let cidrs = crate::proxy_trust::trusted_cidrs(policies);
    let effective_ip = effective_client_ip_trusted(peer, request, &cidrs, crate::proxy_trust::proxy_header_name(policies), trusted_uds);
    request
        .headers
        .insert(String::from("x-real-ip"), effective_ip);
}

/// Strict-mode correlation derived from the effective request id
/// (SHA-256, first 16 bytes). `None` outside Strict mode or without a
/// strict-valid header value.
pub(crate) fn strict_correlation_id(
    request: &crate::http_server::HttpRequest,
    mode: crate::route_policies::RequestIdMode,
) -> Option<orion_contracts::CorrelationId> {
    if mode != crate::route_policies::RequestIdMode::Strict {
        return None;
    }
    let id = request
        .headers
        .get("x-request-id")
        .and_then(|value| crate::request_hooks::strict_valid_request_id(value))?;
    let digest = orion_crypto::sha256(id.as_bytes());
    let mut id_bytes = [0u8; 16];
    id_bytes.copy_from_slice(&digest[..16]);
    Some(orion_contracts::CorrelationId::new(
        orion_contracts::Uuid::from_bytes(id_bytes),
    ))
}

/// Formats a `WWW-Authenticate` value with the same safety rules as
/// `orion_auth::auth_challenge` (kept local so finish sites do not pull
/// the auth crate into builds without the `auth` feature).
/// Whether a well-formed credential was presented (any scheme with a
    /// token, or a non-empty API key) — the `invalid_token` trigger.
fn presented_wellformed(headers: &BTreeMap<String, String>) -> bool {
    headers.get("x-api-key").is_some_and(|value| !value.trim().is_empty())
        || headers.get("authorization").is_some_and(|value| {
            value
                .split_once(' ')
                .is_some_and(|(_, rest)| !rest.trim().is_empty())
        })
}

fn format_auth_challenge(
    scheme: &str,
    realm: &str,
    headers: &BTreeMap<String, String>,
    extras: &crate::route_policies::ChallengeExtrasOwned,
) -> Option<String> {
    let presented_invalid = !scheme.eq_ignore_ascii_case("basic") && presented_wellformed(headers);
    if realm.is_empty() || realm.bytes().any(|b| b == b'"' || b < 0x20 || b == 0x7f) {
        return None;
    }
    if scheme.is_empty()
        || !scheme.bytes().all(|b| (0x21..=0x7e).contains(&b) && !matches!(b, b'"' | b'\\' | b'(' | b')' | b'<' | b'>' | b'@' | b',' | b';' | b':' | b'/' | b'[' | b']' | b'?' | b'=' | b'{' | b'}'))
    {
        return None;
    }
    let mut out = if scheme.eq_ignore_ascii_case("basic") {
        format!("{scheme} realm=\"{realm}\", charset=\"UTF-8\"")
    } else if presented_invalid {
        format!("{scheme} realm=\"{realm}\", error=\"invalid_token\"")
    } else {
        format!("{scheme} realm=\"{realm}\"")
    };
    for (name, value) in [
        ("error_description", &extras.error_description),
        ("error_uri", &extras.error_uri),
        ("scope", &extras.scope),
    ] {
        if let Some(value) = value {
            if value.is_empty() || value.bytes().any(|b| b == b'"' || b < 0x20 || b == 0x7f) {
                return None;
            }
            let _ = core::fmt::Write::write_fmt(&mut out, format_args!(", {name}=\"{value}\""));
        }
    }
    Some(out)
}

/// Builds the header map for a problem-details error finish: correlation
/// headers, content type, optional response-time, and the 401 challenge
/// per the configured modes.
#[expect(clippy::too_many_arguments, reason = "error finish decoration carries both mode/capture inputs")]
pub(crate) fn error_finish_headers(
    request_id: &str,
    ts_ms: u64,
    status: u16,
    challenge_mode: crate::route_policies::AuthChallengeMode,
    challenge_realm: Option<&str>,
    extras: &crate::route_policies::ChallengeExtrasOwned,
    presented_authorization: Option<&str>,
    presented_api_key: Option<&str>,
    response_time_mode: orion_contracts::ResponseTimeHeaderMode,
    started: std::time::Instant,
    policy_headers: &[(String, String)],
) -> BTreeMap<String, String> {
    let mut headers = correlation_headers(request_id, ts_ms);
    headers.insert(String::from("content-type"), String::from("application/problem+json"));
    merge_security_headers(&mut headers, policy_headers);
    if let Some((name, value)) = response_time_header(response_time_mode, started) {
        join_list_header(&mut headers, name, &value);
    }
    let mut probe_headers = BTreeMap::new();
    if let Some(authorization) = presented_authorization {
        probe_headers.insert(String::from("authorization"), authorization.to_owned());
    }
    if let Some(api_key) = presented_api_key {
        probe_headers.insert(String::from("x-api-key"), api_key.to_owned());
    }
    for (name, value) in auth_challenge_headers(challenge_mode, challenge_realm, &probe_headers, status, extras) {
        if name == "www-authenticate" {
            join_list_header(&mut headers, &name, &value);
        } else {
            headers.insert(name, value);
        }
    }
    headers
}

/// Whether a credentialed Unix-socket peer's forwarded headers
/// are trusted for client-IP resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TrustedUds {
    /// Standard peer trust rules apply.
    Standard,
    /// The peer arrived over a trusted Unix socket.
    Trusted,
}

/// Walks the forwarded chain from the nearest hop outward, stopping at the
/// first untrusted address; a trusted Unix-socket peer skips the CIDR gate.
pub(crate) fn effective_client_ip_trusted(
    peer: std::net::SocketAddr,
    request: &crate::http_server::HttpRequest,
    cidrs: &orion_security::TrustedCidrs,
    header_name: &str,
    trusted_uds: TrustedUds,
) -> String {
    if trusted_uds == TrustedUds::Standard && (peer.port() == 0 || !crate::proxy_trust::is_trusted_proxy(peer.ip(), cidrs)) { return peer.ip().to_string(); }
    if let Some(forwarded) = request.headers.get(header_name) {
        for hop in forwarded.rsplit(',').map(str::trim).filter(|h| !h.is_empty()) {
            let Ok(ip) = hop.parse::<std::net::IpAddr>() else { return peer.ip().to_string() };
            if !crate::proxy_trust::is_trusted_proxy(ip, cidrs) { return ip.to_string(); }
        }
    }
    peer.ip().to_string()
}

/// Promotes `X-Forwarded-Host` into the `Host` header for trusted
/// peers (first value only, authority-validated).
pub(crate) fn promote_forwarded_host(request: &mut crate::http_server::HttpRequest, trusted: TrustedUds) {
    if trusted == TrustedUds::Standard {
        return;
    }
    if let Some(forwarded_host) = request.headers.get("x-forwarded-host").cloned() {
        let first = forwarded_host.split(',').next().unwrap_or("").trim();
        if orion_security::parse_host_authority(first).is_ok() {
            request.headers.insert(String::from("host"), String::from(first));
        }
    }
}

/// Returns the immediate 405 response when GET-only mode rejects
/// the request method.
pub(crate) fn get_only_rejection(
    request: &crate::http_server::HttpRequest,
    policies: &crate::route_policies::RoutePolicies,
) -> Option<(u16, Vec<u8>, BTreeMap<String, String>)> {
    let is_preflight = request.method.eq_ignore_ascii_case("OPTIONS")
        && request.headers.keys().any(|name| name.eq_ignore_ascii_case("origin"))
        && request.headers.keys().any(|name| name.eq_ignore_ascii_case("access-control-request-method"));
    if policies.get_only && !is_preflight && !request.method.eq_ignore_ascii_case("GET") && !request.method.eq_ignore_ascii_case("HEAD") {
        let mut headers = BTreeMap::new();
        headers.insert(String::from("allow"), String::from("GET, HEAD"));
        headers.insert(String::from("content-type"), String::from("application/json"));
        return Some((405, br#"{"error":"method not allowed"}"#.to_vec(), headers));
    }
    None
}

#[cfg(test)]
mod append_tests {
    use super::join_list_header;
    use std::collections::BTreeMap;

    #[test]
    fn join_merges_into_handler_value_case_insensitively() {
        let mut headers = BTreeMap::from([(String::from("Server-Timing"), String::from("db;dur=5"))]);
        join_list_header(&mut headers, "server-timing", "total;dur=3");
        assert_eq!(headers.len(), 1);
        assert_eq!(headers.get("Server-Timing").map(String::as_str), Some("db;dur=5, total;dur=3"));
        join_list_header(&mut headers, "x-request-id", "abc");
        assert_eq!(headers.get("x-request-id").map(String::as_str), Some("abc"));
    }

    #[test]
    fn mark_cache_control_private_strips_public_and_covers() {
        use super::mark_cache_control_private;
        let mut headers = BTreeMap::from([(String::from("Cache-Control"), String::from("public, max-age=60"))]);
        mark_cache_control_private(&mut headers);
        assert_eq!(headers.get("Cache-Control").map(String::as_str), Some("max-age=60, private"));
        let mut stored = BTreeMap::from([(String::from("cache-control"), String::from("no-store"))]);
        mark_cache_control_private(&mut stored);
        assert_eq!(stored.get("cache-control").map(String::as_str), Some("no-store"));
        let mut scoped = BTreeMap::from([(String::from("cache-control"), String::from("no-store=field"))]);
        mark_cache_control_private(&mut scoped);
        assert_eq!(scoped.get("cache-control").map(String::as_str), Some("no-store=field, private"), "field-scoped no-store does not cover the body");
        let mut bare = BTreeMap::new();
        mark_cache_control_private(&mut bare);
        assert_eq!(bare.get("cache-control").map(String::as_str), Some("private"));
        let mut quoted = BTreeMap::from([(String::from("cache-control"), String::from("public, x-thing=\"a,b\""))]);
        mark_cache_control_private(&mut quoted);
        assert_eq!(quoted.get("cache-control").map(String::as_str), Some("x-thing=\"a,b\", private"), "quoted commas stay inside their directive");
        let mut malformed = BTreeMap::from([(String::from("cache-control"), String::from("public, x=\"open"))]);
        mark_cache_control_private(&mut malformed);
        assert_eq!(malformed.get("cache-control").map(String::as_str), Some("private"), "unbalanced quotes fail closed");
    }

    #[test]
    fn multi_scheme_challenge_concatenates_without_duplicates() {
        use crate::route_policies::{AuthChallengeMode, ChallengeExtrasOwned};
        let extras = ChallengeExtrasOwned {
            error_description: None,
            error_uri: None,
            scope: None,
            additional_schemes: vec![String::from("Basic"), String::from("bearer"), String::from("ApiKey")],
        };
        let headers = BTreeMap::new();
        let out = super::auth_challenge_headers(AuthChallengeMode::BearerRealm, Some("api"), &headers, 401, &extras);
        let challenge = out.get("www-authenticate").expect("challenge present");
        assert_eq!(challenge, "Bearer realm=\"api\", Basic realm=\"api\", charset=\"UTF-8\", ApiKey realm=\"api\"", "primary plus distinct additional schemes, duplicate bearer skipped: {challenge}");
    }

    #[test]
    fn backtrace_serialization_is_debug_gated_and_escaped() {
        use orion_contracts::{DomainError, ErrorKind};
        let traced = DomainError::new(ErrorKind::Internal, "TRACED", "boom").with_backtrace_text(String::from("line-1\nline-2"));
        let debug_field = super::backtrace_json_field(&traced, super::BacktraceMode::Debug);
        assert!(debug_field.contains("\"backtrace\""), "debug includes trace: {debug_field}");
        assert!(!debug_field.contains('\n'), "trace newlines escaped: {debug_field}");
        assert_eq!(super::backtrace_json_field(&traced, super::BacktraceMode::Release), "", "release omits trace");
        let plain = DomainError::new(ErrorKind::Internal, "PLAIN", "boom");
        assert_eq!(super::backtrace_json_field(&plain, super::BacktraceMode::Debug), "", "no trace without capture");
    }
}
