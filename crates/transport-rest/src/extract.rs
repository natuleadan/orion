//! Fuzz-target entry helper and safe key sanitization for REST extractors.

use std::io::Read;

use crate::error::RestError;
use crate::http_types::HttpRequest;
use crate::router::{
    DuplicateParamPolicy, check_header_block_limits, etag_matches, negotiate_accept,
    parse_form_urlencoded, parse_query_strict, require_content_type, sanitize_csv_cell,
};

/// Sanitizes an asset or extractor key rejecting traversal (`..`, NUL, backslashes).
pub fn sanitize_asset_key(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.contains('\0') || raw.contains('\\') {
        return None;
    }
    let mut parts = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return None;
        }
        parts.push(seg);
    }
    Some(parts.join("/"))
}

/// Parses an inverted-safe `Range: bytes=start-end` header (`u64` bounds).
pub fn parse_byte_range(header: &str, total_len: u64) -> Option<(u64, u64)> {
    let spec = header.trim().strip_prefix("bytes=")?;
    let (s_str, e_str) = spec.split_once('-')?;
    let start: u64 = s_str.parse().ok()?;
    let end: u64 = if e_str.is_empty() {
        total_len.checked_sub(1)?
    } else {
        e_str.parse().ok()?
    };
    if start > end || end >= total_len {
        return None;
    }
    Some((start, end))
}

/// Rejects unsafe request-target queries (control characters, fragments, or HPP duplicates).
pub fn query_is_safe(query: &str) -> bool {
    if query.chars().any(|ch| ch.is_control() || ch == '#') {
        return false;
    }
    query.is_empty() || parse_query_strict(query).is_ok()
}

/// Requires a non-empty HTTP/1.1 `Host` header (case-insensitive).
///
/// # Errors
///
/// Returns [`RestError::BadRequest`] when `Host` is missing or blank.
pub fn require_host(headers: &[(String, String)]) -> Result<&str, RestError> {
    let mut found: Option<&str> = None;
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("host") {
            if found.is_some() {
                return Err(RestError::BadRequest("duplicate Host header"));
            }
            let host = value.trim();
            if host.is_empty()
                || host.contains('@')
                || host.chars().any(|ch| ch.is_control() || ch.is_whitespace())
            {
                return Err(RestError::BadRequest("invalid Host header"));
            }
            found = Some(host);
        }
    }
    found.ok_or(RestError::BadRequest("missing Host header"))
}

/// Returns the first `Cookie` value for `name` across all `Cookie` headers.
///
/// Cookie pairs are separated by `;`; names and values are trimmed and
/// compared case-sensitively per RFC 6265.
/// A bare cookie name without `=` yields an empty value; absence yields `None`.
///
/// # Examples
///
/// ```
/// use orion_transport_rest::extract::cookie_value;
///
/// let headers = vec![
///     (String::from("cookie"), String::from("sid=abc; dark")),
///     (String::from("Cookie"), String::from("theme=deep")),
/// ];
/// assert_eq!(cookie_value(&headers, "sid"), Some("abc"));
/// assert_eq!(cookie_value(&headers, "dark"), Some(""));
/// assert_eq!(cookie_value(&headers, "theme"), Some("deep"));
/// assert_eq!(cookie_value(&headers, "missing"), None);
/// ```
#[must_use]
pub fn cookie_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    for (header, value) in headers {
        if header.eq_ignore_ascii_case("cookie")
            && let Some(found) = cookie_pair_value(value, name)
        {
            return Some(found);
        }
    }
    None
}

/// Value of one pair in a `Cookie` header value (`a=1; b=2`).
///
/// Keys are trimmed and matched case-sensitively; a bare name without `=`
/// yields `Some("")`. Values may contain `=` (split happens at most once).
#[must_use]
pub fn cookie_pair_value<'a>(value: &'a str, name: &str) -> Option<&'a str> {
    for pair in value.split(';') {
        let mut parts = pair.splitn(2, '=');
        let key = parts.next().unwrap_or("").trim();
        if key == name {
            return Some(parts.next().map_or("", str::trim));
        }
    }
    None
}

/// Single-read body view shared by raw and structured extractors.
///
/// # Examples
///
/// ```
/// use orion_transport_rest::extract::SharedBody;
/// use orion_transport_rest::{HttpMethod, HttpRequest};
///
/// let request = HttpRequest::new(HttpMethod::Post, "/", "", &[], br#"{"a":1}"#, 0);
/// let body = SharedBody::from_request(&request);
/// assert_eq!(body.raw_bytes(), br#"{"a":1}"#);
/// assert_eq!(body.json_text(), Ok(r#"{"a":1}"#));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedBody {
    bytes: Vec<u8>,
}

impl SharedBody {
    /// Captures the buffered request body once for every extractor.
    #[must_use]
    pub fn from_request(request: &HttpRequest) -> Self {
        Self {
            bytes: request.body().to_vec(),
        }
    }

    /// Borrows the raw bytes without consuming the stored body.
    #[must_use]
    pub fn raw_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Captures a streamed body once, bounded by `max_bytes`.
    ///
    /// The captured bytes are shared by every extractor exactly like a
    /// buffered body; bodies exceeding the cap reject before any
    /// extractor sees a partial view.
    ///
    /// # Errors
    ///
    /// Returns [`RestError::PayloadLimitExceeded`] when the stream
    /// exceeds `max_bytes`, or [`RestError::BadRequest`] when reading
    /// the stream fails.
    pub fn from_stream<R: Read>(mut reader: R, max_bytes: usize) -> Result<Self, RestError> {
        let mut bytes = Vec::new();
        let mut buffer = [0_u8; 8_192];
        loop {
            let read = match reader.read(&mut buffer) {
                Ok(read) => read,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_err) => return Err(RestError::BadRequest("body stream read failed")),
            };
            if read == 0 {
                break;
            }
            if bytes.len() + read > max_bytes {
                return Err(RestError::PayloadLimitExceeded);
            }
            bytes.extend_from_slice(&buffer[..read]);
        }
        Ok(Self { bytes })
    }

    /// Borrows the body as a trimmed JSON object without consuming it.
    ///
    /// # Errors
    ///
    /// Returns [`RestError::BadRequest`] when the body is not UTF-8 or not a JSON object.
    pub fn json_text(&self) -> Result<&str, RestError> {
        let text = core::str::from_utf8(&self.bytes)
            .map_err(|_err| RestError::BadRequest("invalid json body"))?;
        let trimmed = text.trim();
        if trimmed.starts_with('{') && trimmed.ends_with('}') {
            Ok(trimmed)
        } else {
            Err(RestError::BadRequest("invalid json body"))
        }
    }
}

/// Rejects HTTP/1.1 request-smuggling patterns (`CL` + `TE: chunked`, divergent `Content-Length`).
///
/// Transfer codings other than plain `chunked` or `identity` are rejected
/// outright: parameters (`chunked;ext=1`) and unknown codings are treated as
/// obfuscation attempts, since this edge never decodes them itself.
///
/// # Errors
///
/// Returns [`RestError::BadRequest`] on `CL` + `TE: chunked` coexistence, on
/// multiple `Content-Length` values that disagree, or on any non-identity,
/// non-plain-`chunked` coding.
pub fn reject_smuggling(headers: &[(String, String)]) -> Result<(), RestError> {
    let mut lengths: Vec<&str> = Vec::new();
    let mut chunked = false;
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("content-length") {
            lengths.push(value.trim());
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            for coding in value.split(',') {
                let token = coding.split(';').next().unwrap_or("").trim();
                if token.eq_ignore_ascii_case("chunked") {
                    chunked = true;
                } else if !token.eq_ignore_ascii_case("identity") && !token.is_empty() {
                    return Err(RestError::BadRequest("unsupported Transfer-Encoding"));
                }
            }
        }
    }
    if chunked && !lengths.is_empty() {
        return Err(RestError::BadRequest("clashing Content-Length and Transfer-Encoding"));
    }
    let mut distinct = lengths.iter();
    if let Some(first) = distinct.next() && distinct.any(|other| *other != *first) {
        return Err(RestError::BadRequest("divergent Content-Length values"));
    }
    Ok(())
}

/// Acceptance state of one REST parser during corpus replay.
///
/// # Examples
///
/// ```
/// use orion_transport_rest::extract::RestParserOutcome;
///
/// assert_eq!(RestParserOutcome::Accepted, RestParserOutcome::Accepted);
/// ```
#[cfg(feature = "assets")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "closed parser acceptance set")]
pub enum RestParserOutcome {
    /// The parser accepted the seed.
    Accepted,
    /// The parser rejected the seed.
    Rejected,
}

/// Observable outcomes of one replayed REST extractor seed.
///
/// # Examples
///
/// ```
/// use orion_transport_rest::extract::{RestParserOutcome, replay_rest};
///
/// let outcome = replay_rest(b"report.txt").expect("utf-8 seed");
/// assert_eq!(outcome.asset_key, RestParserOutcome::Accepted);
/// ```
#[cfg(feature = "assets")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RestReplayOutcome {
    /// Whether the asset key passes cross-platform validation.
    pub asset_key: RestParserOutcome,
    /// Whether the seed parses as a bounded byte range.
    pub byte_range: RestParserOutcome,
    /// Whether the seed parses as a strict query string.
    pub query: RestParserOutcome,
}

/// Replays one corpus seed and returns per-parser outcomes.
///
/// Returns `None` when the seed is not UTF-8.
///
/// # Examples
///
/// ```
/// use orion_transport_rest::extract::{RestParserOutcome, replay_rest};
///
/// let outcome = replay_rest(b"CON.txt").expect("utf-8 seed");
/// assert_eq!(outcome.asset_key, RestParserOutcome::Rejected);
/// assert_eq!(replay_rest(&[0xff]), None);
/// ```
#[cfg(feature = "assets")]
pub fn replay_rest(data: &[u8]) -> Option<RestReplayOutcome> {
    let text = core::str::from_utf8(data).ok()?;
    let outcome = |accepted: bool| {
        if accepted {
            RestParserOutcome::Accepted
        } else {
            RestParserOutcome::Rejected
        }
    };
    Some(RestReplayOutcome {
        asset_key: outcome(crate::assets::validate_platform_asset_key(text).is_ok()),
        byte_range: outcome(parse_byte_range(text, 4_096).is_some()),
        query: outcome(parse_query_strict(text).is_ok()),
    })
}

/// Fuzz-target entry helper for `fuzz_rest_extractors`.
pub fn fuzz_parse_rest(data: &[u8]) {
    if let Ok(s) = core::str::from_utf8(data) {
        let _ = parse_query_strict(s);
        let _ = parse_form_urlencoded(s, DuplicateParamPolicy::Reject);
        let _ = sanitize_csv_cell(s);
        let _ = sanitize_asset_key(s);
        let _ = parse_byte_range(s, 4_096);
        let _ = require_content_type(Some(s), "application/json");
        let pairs = [(String::from("Host"), String::from(s))];
        let _ = require_host(&pairs);
        let _ = reject_smuggling(&pairs);
        let _ = check_header_block_limits([("k", s)], 64, 8_192);
        let _ = etag_matches(Some(s), "\"etag\"");
        let _ = negotiate_accept(Some(s), &["application/json"]);
        #[cfg(feature = "assets")]
        crate::assets::fuzz_parse_assets(data);
    }
}

#[cfg(test)]
mod tests {
    use super::{SharedBody, cookie_value};
    use crate::http_types::HttpRequest;
    use crate::method::HttpMethod;

    #[test]
    fn cookies_span_headers_and_bare_names() {
        let headers = vec![
            (String::from("Cookie"), String::from("sid=abc; dark")),
            (String::from("cookie"), String::from("theme=deep; flat")),
        ];
        assert_eq!(cookie_value(&headers, "sid"), Some("abc"));
        assert_eq!(cookie_value(&headers, "dark"), Some(""));
        assert_eq!(cookie_value(&headers, "theme"), Some("deep"));
        assert_eq!(cookie_value(&headers, "flat"), Some(""));
        assert_eq!(cookie_value(&headers, "missing"), None);
    }

    #[test]
    fn raw_and_json_extractors_share_one_body() {
        let request = HttpRequest::new(
            HttpMethod::Post,
            "/echo",
            "",
            &[],
            br#"{"a":1}"#,
            0,
        );
        let body = SharedBody::from_request(&request);
        assert_eq!(body.raw_bytes(), br#"{"a":1}"#);
        assert_eq!(body.json_text().expect("json object"), r#"{"a":1}"#);
        assert_eq!(body.raw_bytes(), br#"{"a":1}"#, "no double consumption");
        assert_eq!(body.json_text().expect("still readable"), r#"{"a":1}"#);
    }

    struct FailReader;

    /// Yields five bytes once, then fails: partial captures are discarded.
    struct PartialThenFail {
        served: bool,
    }

    impl std::io::Read for PartialThenFail {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.served {
                return Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "died mid-stream"));
            }
            self.served = true;
            buf[..5].copy_from_slice(b"hello");
            Ok(5)
        }
    }

    /// Interrupts twice before serving its bytes: retries are not failures.
    struct InterruptedThenOk {
        attempts: u32,
    }

    impl std::io::Read for InterruptedThenOk {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.attempts += 1;
            if self.attempts <= 2 {
                return Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "again"));
            }
            if self.attempts == 3 {
                buf[..3].copy_from_slice(b"abc");
                return Ok(3);
            }
            Ok(0)
        }
    }

    impl std::io::Read for FailReader {
        fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "stream died"))
        }
    }

    #[test]
    fn stream_capture_shares_one_bounded_body() {
        use std::io::Cursor;

        use crate::error::RestError;

        let body = SharedBody::from_stream(Cursor::new(br#"{"a":1}"#.to_vec()), 64)
            .expect("stream within cap");
        assert_eq!(body.json_text().expect("json object"), r#"{"a":1}"#);
        assert_eq!(body.raw_bytes(), br#"{"a":1}"#, "shared after capture");

        let exact = SharedBody::from_stream(Cursor::new(vec![7_u8; 64]), 64).expect("at cap");
        assert_eq!(exact.raw_bytes().len(), 64, "exactly at cap is accepted");

        assert_eq!(
            SharedBody::from_stream(Cursor::new(vec![7_u8; 65]), 64),
            Err(RestError::PayloadLimitExceeded),
            "one byte over the cap rejects"
        );

        assert_eq!(
            SharedBody::from_stream(FailReader, 64),
            Err(RestError::BadRequest("body stream read failed"))
        );

        let large = SharedBody::from_stream(Cursor::new(vec![3_u8; 20_000]), 20_000)
            .expect("multi-chunk at cap");
        assert_eq!(large.raw_bytes().len(), 20_000, "multi-chunk capture accumulates");
        assert_eq!(
            SharedBody::from_stream(Cursor::new(vec![3_u8; 20_001]), 20_000),
            Err(RestError::PayloadLimitExceeded),
            "cap enforced across chunk boundaries"
        );
        assert_eq!(
            SharedBody::from_stream(PartialThenFail { served: false }, 64),
            Err(RestError::BadRequest("body stream read failed")),
            "mid-stream failure discards the partial body"
        );
        let retried = SharedBody::from_stream(InterruptedThenOk { attempts: 0 }, 64)
            .expect("interrupted reads retry");
        assert_eq!(retried.raw_bytes(), b"abc");
    }

    #[test]
    fn malformed_and_duplicate_cookie_pairs_are_deterministic() {
        let headers = [
            (String::from("cookie"), String::from("; ; =x; sid=first; sid=second")),
            (String::from("Cookie"), String::from("sid=third; theme=deep")),
        ];
        assert_eq!(super::cookie_value(&headers, "sid"), Some("first"), "first header and first pair win");
        assert_eq!(super::cookie_value(&headers, "theme"), Some("deep"), "later header still contributes");
        assert_eq!(super::cookie_pair_value("sid=first; sid=second", "sid"), Some("first"), "duplicate name uses first pair");
        assert_eq!(super::cookie_pair_value("broken; a=b", "broken"), Some(""), "bare name is present-empty");
        assert_eq!(super::cookie_value(&headers, "missing"), None, "absent cookie stays none");
    }
}
