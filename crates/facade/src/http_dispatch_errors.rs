//! Correlation headers, auth challenge headers and problem-details bodies.

use std::collections::BTreeMap;

use orion_contracts::{DomainError, ErrorKind};
use orion_security::HeaderSanitize;

pub(crate) fn correlation_headers(request_id: &str, timestamp_ms: u64) -> BTreeMap<String, String> { BTreeMap::from([(String::from("x-request-id"), HeaderSanitize::sanitize_component(request_id)), (String::from("x-request-timestamp"), timestamp_ms.to_string())]) }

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
        crate::route_policies::AuthChallengeMode::LegacyBasicOnly => {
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
    out.insert(String::from("www-authenticate"), challenge);
    out.insert(String::from("cache-control"), String::from("no-store"));
    out.insert(String::from("vary"), String::from("Authorization"));
    out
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
    let backtrace_part = if cfg!(debug_assertions) {
        err.backtrace().map_or_else(String::new, |trace| format!(",\"backtrace\":\"{}\"", orion_security::escape_json_string(trace)))
    } else { String::new() };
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
    for (name, value) in policy_headers {
        headers.entry(name.clone()).or_insert_with(|| value.clone());
    }
    if let Some((name, value)) = response_time_header(response_time_mode, started) {
        headers.entry(String::from(name)).or_insert(value);
    }
    let mut probe_headers = BTreeMap::new();
    if let Some(authorization) = presented_authorization {
        probe_headers.insert(String::from("authorization"), authorization.to_owned());
    }
    if let Some(api_key) = presented_api_key {
        probe_headers.insert(String::from("x-api-key"), api_key.to_owned());
    }
    for (name, value) in auth_challenge_headers(challenge_mode, challenge_realm, &probe_headers, status, extras) {
        headers.insert(name, value);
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
