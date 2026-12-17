//! Request-head parsing and interim-continue helpers.

use std::collections::BTreeMap;

use orion_contracts::DomainError;

use crate::http_util::bad_request;
use crate::server_config::HttpVersionPolicy;

/// Writes an interim `100 Continue` response before the body is read.
pub(super) async fn write_continue<S: tokio::io::AsyncWrite + Unpin>(stream: &mut S) -> Result<(), DomainError> {
    use tokio::io::AsyncWriteExt as _;
    stream
        .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
        .await
        .map_err(|_err| bad_request("write 100 continue failed"))
}

/// True when the parsed head explicitly expects `100-continue` on HTTP/1.1.
pub(super) fn expects_continue(version: &str, headers: &BTreeMap<String, String>) -> bool {
    version == "HTTP/1.1"
        && headers
            .get("expect")
            .is_some_and(|value| value.trim().eq_ignore_ascii_case("100-continue"))
}

/// Parses the request line and folds every header line into a normalized map.
pub(super) fn parse_head_lines(
    head: &str,
    max_headers: Option<usize>,
    version_policy: HttpVersionPolicy,
) -> Result<(String, String, BTreeMap<String, String>), DomainError> {
    let mut lines = head.split("\r\n");
    let request_line = lines.next().ok_or_else(|| bad_request("missing request line"))?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().ok_or_else(|| bad_request("missing method"))?;
    let path = parts.next().ok_or_else(|| bad_request("missing path"))?;
    let version = parts.next().unwrap_or("HTTP/1.1");
    let allowed = version == "HTTP/1.1" || (matches!(version_policy, HttpVersionPolicy::Allow10) && version == "HTTP/1.0");
    if !allowed {
        return Err(bad_request("unsupported version"));
    }
    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    let mut count = 0_usize;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        count += 1;
        if max_headers.is_some_and(|limit| count > limit) {
            return Err(bad_request("too many headers"));
        }
        push_header_line(&mut headers, line)?;
    }
    Ok((method.to_ascii_uppercase(), path.to_owned(), headers))
}

/// Parses one `name: value` header line and folds duplicates into the header map.
pub(super) fn push_header_line(headers: &mut BTreeMap<String, String>, line: &str) -> Result<(), DomainError> {
    let (name, value) = line.split_once(':').ok_or_else(|| bad_request("invalid header"))?;
    let trimmed_name = name.trim();
    if trimmed_name.is_empty() || trimmed_name.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(bad_request("invalid header"));
    }
    let key = trimmed_name.to_ascii_lowercase();
    let val = value.trim();
    let Some(existing) = headers.get_mut(&key) else {
        headers.insert(key, val.to_owned());
        return Ok(());
    };
    if key == "content-length" {
        if existing != val {
            return Err(bad_request("conflicting content-length"));
        }
        return Ok(());
    }
    existing.push_str(if key == "cookie" { "; " } else { ", " });
    existing.push_str(val);
    Ok(())
}
