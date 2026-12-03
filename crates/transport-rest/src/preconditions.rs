//! RFC 9110 preconditions (`If-Match`, `If-None-Match`, `If-Range`), egress
//! guards (CSV injection, response ceilings, header budgets) and redirect
//! helpers shared by the REST pipeline and asset responses.

use orion_resilience::RateLimiter;
use orion_security::HeaderSanitize;

use crate::error::RestError;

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
