//! RFC 9110 preconditions (`If-Match`, `If-None-Match`, `If-Range`), egress
//! guards (CSV injection, response ceilings, header budgets) and redirect
//! helpers shared by the REST pipeline and asset responses.

use orion_resilience::RateLimiter;
use orion_security::HeaderSanitize;

use crate::error::RestError;

/// Iterator over entity-tag tokens splitting only on commas outside quotes.
///
/// Opaque tags cannot contain `"` (RFC 9110), so a plain in-quotes toggle
/// gives the same boundaries as the grammar without a full parser.
struct EtagTokens<'a> {
    rest: &'a str,
}

impl<'a> EtagTokens<'a> {
    fn new(header: &'a str) -> Self {
        Self { rest: header }
    }
}

impl<'a> Iterator for EtagTokens<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<&'a str> {
        let rest = self.rest;
        if rest.is_empty() {
            return None;
        }
        let mut in_quotes = false;
        let mut end = rest.len();
        for (idx, byte) in rest.bytes().enumerate() {
            match byte {
                b'"' => in_quotes = !in_quotes,
                b',' if !in_quotes => {
                    end = idx;
                    break;
                }
                _ => {}
            }
        }
        let (token, remainder) = rest.split_at(end);
        self.rest = remainder.strip_prefix(',').unwrap_or(remainder);
        Some(token.trim())
    }
}

/// Opaque tag of one entity-tag token: strips an exact `W/` prefix and
/// requires surrounding quotes with no inner quote. Anything else (bare
/// values, lowercase `w/`, interior quotes) is not an entity-tag.
fn opaque_of(token: &str) -> Option<&str> {
    let body = token.strip_prefix("W/").unwrap_or(token);
    let bytes = body.as_bytes();
    if bytes.len() >= 2
        && bytes[0] == b'"'
        && bytes[bytes.len() - 1] == b'"'
        && !body[1..body.len() - 1].contains('"')
    {
        Some(&body[1..body.len() - 1])
    } else {
        None
    }
}

/// Evaluates `If-None-Match` against a strong or weak RFC 9110 `ETag` (`true` -> `304`).
///
/// Comparison is weak: tags compare by opaque value only. A `*` token
/// matches any current representation; malformed tokens never match.
pub fn etag_matches(if_none_match: Option<&str>, current_etag: &str) -> bool {
    let Some(hdr) = if_none_match else {
        return false;
    };
    let Some(current) = opaque_of(current_etag.trim()) else {
        return false;
    };
    EtagTokens::new(hdr).any(|tag| tag == "*" || opaque_of(tag) == Some(current))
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
    let Some(current_opaque) = opaque_of(current) else {
        return Err(RestError::PreconditionFailed);
    };
    let matched = EtagTokens::new(header).any(|tag| {
        tag == "*" || (!tag.starts_with("W/") && opaque_of(tag) == Some(current_opaque))
    });
    if matched {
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
pub use orion_codec::sanitize_csv_cell;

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

/// Builds a computed RFC 8288 pagination `Link` header
/// (`first`/`prev`/`next`/`last`) for page-mode responses from a bare
/// path, `total`, `page`, and `limit`. Returns `None` for unusable
/// inputs (non-rooted path, query/fragment/backslash/control bytes in
/// the path, zero limit or total, or a page past the last page).
#[must_use]
pub fn pagination_link_header(total: u64, page: u64, limit: u64, path: &str) -> Option<String> {
    if total == 0 || limit == 0 || page == 0 {
        return None;
    }
    if !path.starts_with('/')
        || path.contains(['?', '#', '\\'])
        || path.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return None;
    }
    let last = total.div_ceil(limit);
    if page > last {
        return None;
    }
    let link = |target: u64, rel: &str| format!("<{path}?page={target}&limit={limit}>; rel=\"{rel}\"");
    let mut parts = vec![link(1, "first")];
    if page > 1 {
        parts.push(link(page - 1, "prev"));
    }
    if page < last {
        parts.push(link(page + 1, "next"));
    }
    if last > 1 {
        parts.push(link(last, "last"));
    }
    Some(parts.join(", "))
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
    use super::{etag_matches, if_match_precondition};

    #[test]
    fn quoted_commas_do_not_split_or_invent_matches() {
        // One tag whose opaque value contains a comma stays whole.
        assert!(etag_matches(Some("\"a,b\""), "\"a,b\""));
        assert!(etag_matches(Some("W/\"c,d\""), "\"c,d\""));
        // A single different tag containing a comma must not match by halves.
        assert!(!etag_matches(Some("\"abc123,xyz\""), "\"abc123\""));
        assert!(!etag_matches(Some("\"abc123\", \"xyz\""), "\"abc123,xyz\""));
    }

    #[test]
    fn malformed_tokens_never_match_weakly() {
        // Quoting is required on both sides.
        assert!(!etag_matches(Some("abc123"), "\"abc123\""));
        assert!(!etag_matches(Some("\"abc123\""), "abc123"));
        // Lowercase weak prefix is not a weak indicator.
        assert!(!etag_matches(Some("w/\"abc123\""), "\"abc123\""));
        assert!(!etag_matches(Some("w/\"abc123\""), "W/\"abc123\""));
        // Interior quote invalidates the token.
        assert!(!etag_matches(Some("\"ab\"c\""), "\"ab\"c\""));
    }

    #[test]
    fn star_and_lists_keep_existing_semantics() {
        assert!(etag_matches(Some("*"), "\"anything\""));
        assert!(etag_matches(Some("\"x\", *"), "\"anything\""));
        assert!(etag_matches(Some(" \"x\" , \"y\" "), "\"y\""));
        assert!(!etag_matches(None, "\"y\""));
        assert!(!etag_matches(Some(""), "\"y\""));
    }

    #[test]
    fn if_match_requires_strong_quoted_equality() {
        assert!(if_match_precondition(Some("\"a,b\""), "\"a,b\"").is_ok());
        assert!(if_match_precondition(Some("\"abc123,xyz\""), "\"abc123\"").is_err());
        assert!(if_match_precondition(Some("W/\"abc123\""), "\"abc123\"").is_err());
        assert!(if_match_precondition(Some("\"abc123\""), "W/\"abc123\"").is_err());
        assert!(if_match_precondition(Some("*"), "\"abc123\"").is_ok());
        assert!(if_match_precondition(Some("abc123"), "\"abc123\"").is_err());
    }

    #[test]
    fn pagination_link_header_computes_first_prev_next_last() {
        let link = super::pagination_link_header(95, 3, 20, "/items").expect("link");
        assert!(link.contains("</items?page=1&limit=20>; rel=\"first\""), "{link}");
        assert!(link.contains("page=2&limit=20>; rel=\"prev\""), "{link}");
        assert!(link.contains("page=4&limit=20>; rel=\"next\""), "{link}");
        assert!(link.contains("page=5&limit=20>; rel=\"last\""), "{link}");
        let first = super::pagination_link_header(95, 1, 20, "/items").expect("link");
        assert!(!first.contains("rel=\"prev\""), "no prev on first page: {first}");
        let last = super::pagination_link_header(95, 5, 20, "/items").expect("link");
        assert!(!last.contains("rel=\"next\""), "no next on last page: {last}");
        assert_eq!(super::pagination_link_header(0, 1, 20, "/items"), None);
        assert_eq!(super::pagination_link_header(95, 6, 20, "/items"), None, "past-the-end page");
        assert_eq!(super::pagination_link_header(95, 1, 20, "https://evil.example/items"), None, "absolute path rejected");
        assert_eq!(super::pagination_link_header(95, 1, 20, "/items?x=1"), None, "query in path rejected");
    }
}
