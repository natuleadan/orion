//! Radix/segment router (`exact >:param > *rest`), OWASP extractors, ETag/304, CSV, and limits.

use std::collections::BTreeMap;

use orion_contracts::{Constraint, DecodedStr, MaxBytes, Uuid};
use orion_resilience::RateLimiter;
use orion_security::HeaderSanitize;

use crate::error::RestError;

/// Route match with extracted path parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteMatch<'a, H> {
 /// Matched handler value.
    pub handler: &'a H,
 /// Extracted `:param` and `*rest` captures.
    pub params: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Segment {
    Exact(String),
    Param(String),
    Wildcard(String),
}

#[derive(Debug, Clone)]
struct RouteEntry<H> {
    method: String,
    segments: Vec<Segment>,
    handler: H,
}

/// Deterministic REST router enforcing exact precedence: `exact >:param > *rest`.
#[derive(Debug, Clone, Default)]
pub struct Router<H> {
    routes: Vec<RouteEntry<H>>,
}

impl<H> Router<H> {
 /// Creates an empty [`Router`].
    pub fn new() -> Self {
        Self { routes: Vec::new() }
    }

 /// Registers a route for `method` and `pattern` (e.g. `"/users/:id"` or `"/files/*rest"`).
    ///
    /// # Panics
    ///
    /// Panics on duplicate `method` + `pattern` to fail fast at startup.
    pub fn add_route(&mut self, method: &str, pattern: &str, handler: H) {
        let segments = split_path(pattern)
            .into_iter()
            .map(|seg| {
                if let Some(name) = seg.strip_prefix(':') {
                    Segment::Param(String::from(name))
                } else if let Some(name) = seg.strip_prefix('*') {
                    Segment::Wildcard(String::from(name))
                } else {
                    Segment::Exact(String::from(seg))
                }
            })
            .collect::<Vec<_>>();
        let upper = method.to_ascii_uppercase();
        assert!(
            !self
                .routes
                .iter()
                .any(|entry| entry.method == upper && entry.segments == segments),
            "duplicate route: {upper} {pattern}"
        );
        self.routes.push(RouteEntry {
            method: upper,
            segments,
            handler,
        });
    }

 /// Matches `(method, path)` picking the highest-precedence route.
    pub fn match_route<'a>(&'a self, method: &str, path: &str) -> Option<RouteMatch<'a, H>> {
        let upper = method.to_ascii_uppercase();
        let req_segs = split_path(path);
        let mut best: Option<((u64, usize), RouteMatch<'a, H>)> = None;

        for entry in &self.routes {
            if entry.method != upper {
                continue;
            }
            if let Some((score, params)) = match_segments(&entry.segments, &req_segs) {
                let replace = match best {
                    None => true,
                    Some((best_score, _)) => score > best_score,
                };
                if replace {
                    best = Some((
                        score,
                        RouteMatch {
                            handler: &entry.handler,
                            params,
                        },
                    ));
                }
            }
        }
        best.map(|(_, m)| m)
    }
}

fn split_path(path: &str) -> Vec<&str> {
    path.trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect()
}

fn match_segments(
    pattern: &[Segment],
    req: &[&str],
) -> Option<((u64, usize), BTreeMap<String, String>)> {
    let mut params = BTreeMap::new();
    let mut exact_count = 0_u64;
    let mut param_count = 0_u64;

    for (idx, seg) in pattern.iter().enumerate() {
        match seg {
            Segment::Wildcard(name) => {
                let rest = req[idx..].join("/");
                params.insert(name.clone(), rest);
                return Some(((exact_count * 1_000 + param_count, idx), params));
            }
            Segment::Exact(lit) => {
                if req.get(idx) != Some(&lit.as_str()) {
                    return None;
                }
                exact_count += 1;
            }
            Segment::Param(name) => {
                let val = req.get(idx)?;
                params.insert(name.clone(), String::from(*val));
                param_count += 1;
            }
        }
    }
    if pattern.len() != req.len() {
        return None;
    }
    Some(((exact_count * 1_000_000 + param_count * 1_000, pattern.len()), params))
}

/// Validates a path parameter via `ValueTransformer` (`Uuid`, `i64`, or `DecodedStr`), returning `400` on failure.
///
/// # Errors
///
/// Returns [`RestError::BadRequest`] if the parameter violates the expected type.
pub fn parse_uuid_param(raw: &str) -> Result<Uuid, RestError> {
    Uuid::parse_str(raw).map_err(|_e| RestError::BadRequest("invalid uuid path parameter"))
}

/// Validates a string path/query parameter against [`Constraint`]s (`400` on failure).
///
/// # Errors
///
/// Returns [`RestError::BadRequest`] if validation fails.
pub fn parse_constrained_param<'a>(
    raw: &'a str,
    max: MaxBytes,
    constraints: &[Constraint],
) -> Result<DecodedStr<'a>, RestError> {
    DecodedStr::parse(raw, max, constraints)
        .map_err(|_e| RestError::BadRequest("invalid parameter format"))
}

/// Parses query string strictly rejecting HTTP Parameter Pollution (duplicate keys -> `400`).
///
/// # Errors
///
/// Returns [`RestError::BadRequest`] on duplicate query keys.
pub fn parse_query_strict(query: &str) -> Result<BTreeMap<String, String>, RestError> {
    let mut map = BTreeMap::new();
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (raw_key, raw_value) = pair.split_once('=').unwrap_or((pair, ""));
        let key = decode_component(raw_key).map_err(|_err| RestError::BadRequest("invalid query parameter"))?;
        let value = decode_component(raw_value).map_err(|_err| RestError::BadRequest("invalid query parameter"))?;
        if map.insert(key, value).is_some() {
            return Err(RestError::BadRequest("duplicate query parameter rejected"));
        }
    }
    Ok(map)
}

/// Policy for repeated keys in `application/x-www-form-urlencoded` payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DuplicateParamPolicy {
 /// Reject any repeated key (`400`) to prevent HPP.
    Reject,
 /// Collect repeated values only where the caller explicitly opted in.
    Collect,
}

/// Parses `application/x-www-form-urlencoded` with explicit HPP policy.
///
/// # Errors
///
/// Returns [`RestError::BadRequest`] on duplicate keys under [`DuplicateParamPolicy::Reject`]
/// or on malformed percent escapes.
pub fn parse_form_urlencoded(
    input: &str,
    policy: DuplicateParamPolicy,
) -> Result<BTreeMap<String, Vec<String>>, RestError> {
    let mut values: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for pair in input.split('&').filter(|part| !part.is_empty()) {
        let (key, raw) = pair.split_once('=').unwrap_or((pair, ""));
        let key = decode_component(key)?;
        let value = decode_component(raw)?;
        let entry = values.entry(key).or_default();
        if !entry.is_empty() && policy == DuplicateParamPolicy::Reject {
            return Err(RestError::BadRequest("duplicate form parameter rejected"));
        }
        entry.push(value);
    }
    Ok(values)
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn decode_component(raw: &str) -> Result<String, RestError> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' => {
                if index + 2 >= bytes.len() {
                    return Err(RestError::BadRequest("malformed percent escape"));
                }
                let high = hex_digit(bytes[index + 1])
                    .ok_or(RestError::BadRequest("malformed percent escape"))?;
                let low = hex_digit(bytes[index + 2])
                    .ok_or(RestError::BadRequest("malformed percent escape"))?;
                out.push(high * 16 + low);
                index += 3;
            }
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_e| RestError::BadRequest("invalid utf-8 parameter"))
}

/// Enforces strict `Content-Type` without MIME sniffing (`415` on mismatch).
///
/// # Errors
///
/// Returns [`RestError::UnsupportedMediaType`] if `content_type` does not match `expected_mime`.
pub fn require_content_type(content_type: Option<&str>, expected_mime: &str) -> Result<(), RestError> {
    let raw = content_type.ok_or(RestError::UnsupportedMediaType)?;
    let mime = raw.split(';').next().unwrap_or("").trim();
    if mime.eq_ignore_ascii_case(expected_mime) {
        Ok(())
    } else {
        Err(RestError::UnsupportedMediaType)
    }
}

/// Negotiates `Accept` header with `q=` weights (`q=0` explicitly excluded; `406` if no match).
///
/// # Errors
///
/// Returns [`RestError::NotAcceptable`] if no offered media type is acceptable.
pub fn negotiate_accept<'a>(accept: Option<&str>, offered: &[&'a str]) -> Result<&'a str, RestError> {
    let Some(header) = accept else {
        return offered.first().copied().ok_or(RestError::NotAcceptable);
    };
    let mut best: Option<(u16, &'a str)> = None;
    for part in header.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let mut pieces = part.split(';');
        let media = pieces.next().unwrap_or("").trim();
        let mut q_milli = 1_000_u16;
        for param in pieces {
            if let Some(q_val) = param.trim().strip_prefix("q=")
                && let Ok(parsed) = q_val.parse::<f32>()
            {
                let clamped = parsed.clamp(0.0, 1.0);
                #[expect(clippy::as_conversions, reason = "clamped 0.0..=1.0 * 1000 fits in u16")]
                #[expect(clippy::cast_possible_truncation, reason = "value <= 1000")]
                #[expect(clippy::cast_sign_loss, reason = "value >= 0.0")]
                {
                    q_milli = (clamped * 1000.0) as u16;
                }
            }
        }
        if q_milli == 0 {
            continue;
        }
        for &cand in offered {
            if (media == "*/*" || media.eq_ignore_ascii_case(cand))
                && best.is_none_or(|(bq, _)| q_milli > bq)
            {
                best = Some((q_milli, cand));
            }
        }
    }
    best.map(|(_, m)| m).ok_or(RestError::NotAcceptable)
}

/// Evaluates `If-None-Match` against a strong or weak RFC 9110 `ETag` (`true` -> `304`).
pub fn etag_matches(if_none_match: Option<&str>, current_etag: &str) -> bool {
    let Some(hdr) = if_none_match else {
        return false;
    };
    let norm_cur = current_etag.trim().strip_prefix("W/").unwrap_or(current_etag.trim());
    hdr.split(',')
        .map(str::trim)
        .any(|tag| tag == "*" || tag.strip_prefix("W/").unwrap_or(tag) == norm_cur)
}

/// Evaluates a strong `If-Match` precondition against the current entity tag.
///
/// # Errors
///
/// Returns [`RestError::PreconditionFailed`] when the strong tag does not match.
pub fn if_match_precondition(if_match: Option<&str>, current_etag: &str) -> Result<(), RestError> {
    let Some(header) = if_match else {
        return Ok(());
    };
    let current = current_etag.trim();
    if current.starts_with("W/") {
        return Err(RestError::PreconditionFailed);
    }
    if header
        .split(',')
        .map(str::trim)
        .any(|tag| tag == "*" || tag == current)
    {
        Ok(())
    } else {
        Err(RestError::PreconditionFailed)
    }
}

/// Reports whether `If-Range` allows serving a partial response.
#[must_use]
pub fn if_range_applies(if_range: Option<&str>, current_etag: &str) -> bool {
    let Some(header) = if_range else {
        return true;
    };
    let current = current_etag.trim();
    !current.starts_with("W/") && header == current
}

/// Neutralizes CSV formula-injection prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`) per OWASP.
pub fn sanitize_csv_cell(cell: &str) -> String {
    if cell.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        let mut out = String::with_capacity(cell.len() + 1);
        out.push('\'');
        out.push_str(cell);
        out
    } else {
        String::from(cell)
    }
}

/// Enforces dynamic `MaxResponseBytes` egress limit.
///
/// # Errors
///
/// Returns [`RestError::PayloadLimitExceeded`] if `len > max_response_bytes`.
pub const fn check_max_response_bytes(len: u64, max_response_bytes: u64) -> Result<(), RestError> {
    if len > max_response_bytes {
        return Err(RestError::PayloadLimitExceeded);
    }
    Ok(())
}

/// Enforces HTTP/2 `CONTINUATION` / header block bounds (`431` on overflow).
///
/// # Errors
///
/// Returns [`RestError::HeadersTooLarge`] if header count or bytes exceed caps.
pub fn check_header_block_limits<'a>(
    headers: impl IntoIterator<Item = (&'a str, &'a str)>,
    max_count: usize,
    max_total_bytes: usize,
) -> Result<(), RestError> {
    let mut count = 0_usize;
    let mut total = 0_usize;
    for (k, v) in headers {
        count += 1;
        total = total.saturating_add(k.len()).saturating_add(v.len());
        if count > max_count || total > max_total_bytes {
            return Err(RestError::HeadersTooLarge);
        }
    }
    Ok(())
}

/// Builds RFC 8288 pagination `Link` header (`rel="next"` / `rel="prev"`).
pub fn build_pagination_link(next_url: Option<&str>, prev_url: Option<&str>) -> Option<String> {
    let mut parts = Vec::new();
    if let Some(next) = next_url {
        parts.push(format!("<{next}>; rel=\"next\""));
    }
    if let Some(prev) = prev_url {
        parts.push(format!("<{prev}>; rel=\"prev\""));
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(", "))
    }
}

/// Builds a `308 Permanent Redirect` HTTPS location for an HTTP request.
pub fn https_redirect_location(host: &str, path_and_query: &str) -> String {
    let component = HeaderSanitize::sanitize_component(&format!("{host}{path_and_query}"));
    let target = format!("https://{component}");
    if component.contains('@') || HeaderSanitize::validate_location(&target).is_err() {
        String::from("https://invalid/")
    } else {
        target
    }
}

/// Applies per-key rate limiting inside the REST pipeline.
///
/// # Errors
///
/// Returns [`RestError::RateLimited`] when the window is exhausted.
pub fn apply_rate_limit(limiter: &mut RateLimiter, key: &str, now_ms: u64) -> Result<u32, RestError> {
    limiter
        .check_and_consume(key, now_ms)
        .map_err(|_e| RestError::RateLimited)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[should_panic(expected = "duplicate route")]
    fn duplicate_route_fails_fast_at_startup() {
        let mut router = Router::new();
        router.add_route("GET", "/files/:id", "one");
        router.add_route("GET", "/files/:id", "two");
    }
}
