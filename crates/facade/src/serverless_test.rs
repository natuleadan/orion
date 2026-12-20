//! In-process test-client surface for [`super::ServerlessApp`]: defaulted
//! timeouts with an optional grace window, plus raw-wire request parsing.

use std::collections::BTreeMap;
use std::time::Duration;

use orion_contracts::{CancellationToken, DomainError, ErrorKind};

use super::{ServerlessApp, ServerlessRequest};

/// Options for [`ServerlessApp::test_with_options`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TestOptions {
    /// Per-request budget; zero means no budget is enforced.
    pub budget: Duration,
    /// Extra window granted after `budget` expires before the test call
    /// fails; zero (the default) fails immediately on expiry.
    pub grace: Duration,
}

impl Default for TestOptions {
    fn default() -> Self {
        Self { budget: Duration::from_millis(500), grace: Duration::ZERO }
    }
}

impl ServerlessApp {
    /// Dispatches one modelled request under the default test options
    /// (500ms budget, failing on timeout).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::RequestTimeout`] (`TEST_TIMEOUT`) when the
    /// deadline expires.
    pub async fn test(&self, request: ServerlessRequest) -> Result<super::ServerlessResponse, DomainError> {
        Box::pin(self.test_with_options(request, &TestOptions::default())).await
    }

    /// Dispatches one modelled request under explicit `options`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::RequestTimeout`] (`TEST_TIMEOUT`) when the
    /// deadline (plus `grace`, when nonzero) expires; the request
    /// token is cancelled in that case.
    pub async fn test_with_options(
        &self,
        request: ServerlessRequest,
        options: &TestOptions,
    ) -> Result<super::ServerlessResponse, DomainError> {
        if options.budget.is_zero() {
            return Ok(self.handle(request).await);
        }
        let token = CancellationToken::new();
        let child = token.child();
        let future = self.handle_inner(request, child);
        tokio::pin!(future);
        let expired = || DomainError::new(ErrorKind::RequestTimeout, "TEST_TIMEOUT", "test request timed out");
        match tokio::time::timeout(options.budget, &mut future).await {
            Ok(response) => Ok(response),
            Err(_elapsed) if options.grace.is_zero() => {
                token.cancel();
                Err(expired())
            }
            Err(_elapsed) => match tokio::time::timeout(options.grace, &mut future).await {
                Ok(response) => Ok(response),
                Err(_elapsed) => {
                    token.cancel();
                    Err(expired())
                }
            },
        }
    }

    /// Parses `wire` as one raw HTTP request and dispatches it without a
    /// deadline.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] when the wire bytes are not a
    /// well-formed request head/body.
    pub async fn handle_raw_wire(&self, wire: &[u8]) -> Result<super::ServerlessResponse, DomainError> {
        let request = ServerlessRequest::from_raw_wire(wire)?;
        Ok(self.handle(request).await)
    }
}

impl ServerlessRequest {
    /// Parses one raw HTTP/1.x request (`METHOD target HTTP/1.1`, headers,
    /// and a `Content-Length` or chunked body) into a modelled request.
    /// Repeated headers join with `", "`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] (`RAW_WIRE_INVALID`) on a
    /// malformed head, invalid chunk framing, or a truncated body.
    pub fn from_raw_wire(wire: &[u8]) -> Result<Self, DomainError> {
        let invalid = |message: &'static str| DomainError::new(ErrorKind::InvalidInput, "RAW_WIRE_INVALID", message);
        let head_end = find_head_end(wire).ok_or_else(|| invalid("request head terminator not found"))?;
        let (head, mut rest) = wire.split_at(head_end.0);
        let head_text = core::str::from_utf8(head).map_err(|_e| invalid("request head is not utf-8"))?;
        let mut lines = head_text.lines();
        let request_line = lines.next().ok_or_else(|| invalid("missing request line"))?;
        let mut parts = request_line.split_whitespace();
        let method = parts.next().ok_or_else(|| invalid("missing method"))?;
        let target = parts.next().ok_or_else(|| invalid("missing target"))?;
        let version = parts.next().ok_or_else(|| invalid("missing http version"))?;
        if parts.next().is_some()
            || !version
                .strip_prefix("HTTP/")
                .is_some_and(|numbers| {
                    let mut split = numbers.split('.');
                    matches!((split.next(), split.next(), split.next()), (Some(major), Some(minor), None) if !major.is_empty() && !minor.is_empty() && major.bytes().all(|b| b.is_ascii_digit()) && minor.bytes().all(|b| b.is_ascii_digit()))
                })
        {
            return Err(invalid("request line does not carry an HTTP version"));
        }
        let mut headers: BTreeMap<String, String> = BTreeMap::new();
        for line in lines {
            if line.starts_with(' ') || line.starts_with('\t') {
                return Err(invalid("obsolete folded header line"));
            }
            let Some((name, value)) = line.split_once(':') else {
                return Err(invalid("malformed header line"));
            };
            let key = name.trim().to_ascii_lowercase();
            if !is_header_token(&key) {
                return Err(invalid("invalid header name"));
            }
            if (key == "host" || key == "content-length" || key == "content-type") && headers.contains_key(&key) {
                return Err(invalid("duplicate singleton header"));
            }
            let value = value.trim();
            match headers.get_mut(&key) {
                Some(existing) => {
                    existing.push_str(", ");
                    existing.push_str(value);
                }
                None => {
                    headers.insert(key, String::from(value));
                }
            }
        }
        rest = &rest[head_end.1..];
        let body = decode_wire_body(rest, &headers)?;
        Ok(Self { method: String::from(method), path: String::from(target), headers, body })
    }
}

fn find_head_end(wire: &[u8]) -> Option<(usize, usize)> {
    let crlf = wire.windows(4).position(|window| window == b"\r\n\r\n").map(|at| (at, 4));
    let lf = wire.windows(2).position(|window| window == b"\n\n").map(|at| (at, 2));
    match (crlf, lf) {
        (Some(c), Some(l)) => Some(if c.0 <= l.0 { c } else { l }),
        (Some(c), None) => Some(c),
        (None, Some(l)) => Some(l),
        (None, None) => None,
    }
}

fn decode_wire_body(rest: &[u8], headers: &BTreeMap<String, String>) -> Result<Vec<u8>, DomainError> {
    let invalid = |message: &'static str| DomainError::new(ErrorKind::InvalidInput, "RAW_WIRE_INVALID", message);
    let chunked = headers
        .get("transfer-encoding")
        .is_some_and(|value| value.to_ascii_lowercase().split(',').any(|part| part.trim() == "chunked"));
    if chunked && headers.contains_key("content-length") {
        return Err(invalid("both transfer-encoding chunked and content-length present"));
    }
    if chunked {
        return decode_chunked(rest);
    }
    match headers.get("content-length") {
        Some(raw) => {
            let len: usize = raw.trim().parse().map_err(|_e| invalid("invalid content-length"))?;
            if rest.len() < len {
                return Err(invalid("body shorter than content-length"));
            }
            if rest.len() > len {
                return Err(invalid("trailing bytes after content-length body"));
            }
            Ok(rest[..len].to_vec())
        }
        None => {
            if rest.is_empty() {
                Ok(Vec::new())
            } else {
                Err(invalid("body bytes without framing"))
            }
        }
    }
}

fn decode_chunked(rest: &[u8]) -> Result<Vec<u8>, DomainError> {
    let invalid = |message: &'static str| DomainError::new(ErrorKind::InvalidInput, "RAW_WIRE_INVALID", message);
    let mut body = Vec::new();
    let mut pos = 0_usize;
    loop {
        let line_end = rest[pos..]
            .windows(2)
            .position(|window| window == b"\r\n")
            .map(|at| pos + at)
            .or_else(|| rest[pos..].iter().position(|b| *b == b'\n').map(|at| pos + at))
            .ok_or_else(|| invalid("unterminated chunk size"))?;
        let line = core::str::from_utf8(&rest[pos..line_end]).map_err(|_e| invalid("chunk size is not utf-8"))?;
        let size_text = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16).map_err(|_e| invalid("invalid chunk size"))?;
        pos = line_end + if rest[line_end] == b'\r' { 2 } else { 1 };
        if size == 0 {
            consume_trailers(rest, pos)?;
            break;
        }
        let end = pos.checked_add(size).ok_or_else(|| invalid("chunk size overflow"))?;
        if rest.len() < end {
            return Err(invalid("chunk body truncated"));
        }
        body.extend_from_slice(&rest[pos..end]);
        pos = end;
        if rest.get(pos) == Some(&b'\r') {
            pos += 1;
        }
        if rest.get(pos) == Some(&b'\n') {
            pos += 1;
        } else {
            return Err(invalid("chunk data not followed by CRLF"));
        }
    }
    Ok(body)
}

/// Consumes trailer lines after the zero chunk up to the blank line
/// (clean EOF right after the zero-size line is also accepted).
fn consume_trailers(rest: &[u8], mut pos: usize) -> Result<(), DomainError> {
    let invalid = || DomainError::new(ErrorKind::InvalidInput, "RAW_WIRE_INVALID", "malformed chunk trailers");
    loop {
        if pos >= rest.len() {
            return Ok(());
        }
        let line_end = rest[pos..]
            .windows(2)
            .position(|window| window == b"\r\n")
            .map(|at| pos + at)
            .or_else(|| rest[pos..].iter().position(|b| *b == b'\n').map(|at| pos + at))
            .ok_or_else(invalid)?;
        if line_end == pos {
            return Ok(());
        }
        let line = core::str::from_utf8(&rest[pos..line_end]).map_err(|_e| invalid())?;
        if !line.contains(':') {
            return Err(invalid());
        }
        pos = line_end + if rest[line_end] == b'\r' { 2 } else { 1 };
    }
}

fn is_header_token(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~')
        })
}
