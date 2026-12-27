//! Upstream response parsing for the HTTP proxy adapter.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use orion_contracts::{DomainError, ErrorKind};

use super::HOP_BY_HOP;
use orion_mux::mux::HttpAdapterResponse;

pub(super) fn parse_response(raw: &[u8]) -> Result<HttpAdapterResponse, DomainError> {
    let invalid = || DomainError::new(ErrorKind::Internal, "HTTP_PROXY_BAD_RESPONSE", "upstream response is malformed");
    let head_end = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(invalid)?;
    let head = core::str::from_utf8(&raw[..head_end]).map_err(|_err| invalid())?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or_else(invalid)?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .ok_or_else(invalid)?;
    let mut headers = BTreeMap::new();
    let mut chunked = false;
    let mut listed: Vec<String> = Vec::new();
    let mut raw_headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let lower = name.trim().to_ascii_lowercase();
            if lower == "transfer-encoding" && value.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            }
            if lower == "connection" {
                listed = value
                    .split(',')
                    .take(32)
                    .map(|token| token.trim().to_ascii_lowercase())
                    .filter(|token| !token.is_empty())
                    .collect();
            }
            raw_headers.push((lower, value.trim().to_owned()));
        }
    }
    for (lower, value) in raw_headers {
        if HOP_BY_HOP.contains(&lower.as_str()) || listed.contains(&lower) {
            continue;
        }
        headers.insert(lower, value);
    }
    let mut body = raw[head_end + 4..].to_vec();
    if chunked {
        body = decode_chunked(&body).ok_or_else(invalid)?;
    }
    Ok(HttpAdapterResponse {
        status,
        body,
        headers,
    })
}

fn decode_chunked(data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0_usize;
    loop {
        let line_end = data[pos..].windows(2).position(|w| w == b"\r\n")? + pos;
        let size_text = core::str::from_utf8(&data[pos..line_end]).ok()?.trim();
        let size = usize::from_str_radix(size_text.split(';').next()?.trim(), 16).ok()?;
        pos = line_end + 2;
        if size == 0 {
            return Some(out);
        }
        let end = pos.checked_add(size)?;
        out.extend_from_slice(data.get(pos..end)?);
        pos = end;
        if data.get(pos..pos + 2)? != b"\r\n" {
            return None;
        }
        pos += 2;
    }
}

fn connection_tokens(headers: &BTreeMap<String, String>) -> Vec<String> {
    let mut tokens = Vec::new();
    for value in headers.values() {
        for token in value.split(',').take(32) {
            let token = token.trim().to_ascii_lowercase();
            if !token.is_empty() {
                tokens.push(token);
            }
        }
    }
    tokens
}


/// Builds the exact wire bytes for one upstream exchange: request line,
/// sanitized headers (hop-by-hop and inbound forwarding headers
/// stripped, server `x-real-ip` forwarded), content length, close.
pub(super) fn build_wire_request(
    method: &str,
    target_path: &str,
    upstream: &str,
    headers: &BTreeMap<String, String>,
    body: &[u8],
) -> Vec<u8> {
    let mut request = format!("{method} {target_path} HTTP/1.1\r\nHost: {upstream}\r\n");
    let listed = connection_tokens(
        &headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("connection"))
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect(),
    );
    for (name, value) in headers {
        let lower = name.to_ascii_lowercase();
        if HOP_BY_HOP.contains(&lower.as_str())
            || listed.contains(&lower)
            || lower == "x-real-ip"
            || lower == "x-forwarded-for"
        {
            continue;
        }
        let _ignored = writeln!(request, "{lower}: {value}\r");
    }
    // The inbound `x-real-ip` entry was overwritten by the server at
    // dispatch time; forward exactly that value, never the client's.
    if let Some(real_ip) = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("x-real-ip"))
        .map(|(_, value)| value.as_str())
        .filter(|value| !value.is_empty() && !value.bytes().any(|b| b == b'\r' || b == b'\n'))
    {
        let _ignored = writeln!(request, "x-real-ip: {real_ip}\r");
    }
    if !body.is_empty() || matches!(method, "POST" | "PUT" | "PATCH") {
        let _ignored = writeln!(request, "Content-Length: {}\r", body.len());
    }
    request.push_str("Connection: close\r\n\r\n");
    let mut wire = request.into_bytes();
    wire.extend_from_slice(body);
    wire
}


