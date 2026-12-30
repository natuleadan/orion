//! AWS Lambda v1/v2 HTTP proxy event decoder and response encoder (`serverless` feature).

use std::collections::BTreeMap;
use std::fmt::Write as _;

use orion_codec::json::JsonValue;
use orion_contracts::{DomainError, ErrorKind};

use crate::serverless::{ServerlessRequest, ServerlessResponse};

/// Maps one Lambda v1/v2 HTTP proxy JSON payload onto a [`ServerlessRequest`].
///
/// # Errors
///
/// Returns [`DomainError`] on invalid UTF-8, invalid JSON, malformed base64, or illegal query chars.
pub(crate) fn event_to_request(payload: &[u8]) -> Result<ServerlessRequest, DomainError> {
    let text = std::str::from_utf8(payload).map_err(|_error| {
        DomainError::new(
            ErrorKind::Internal,
            "SERVERLESS_EVENT_INVALID",
            "invocation payload is not utf-8",
        )
    })?;
    let parsed = orion_codec::json::parse_json(text).map_err(|_error| {
        DomainError::new(
            ErrorKind::Internal,
            "SERVERLESS_EVENT_INVALID",
            "invocation payload is not valid json",
        )
    })?;
    let JsonValue::Object(fields) = &parsed else {
        return Ok(ServerlessRequest {
            method: String::from("POST"),
            path: String::from("/"),
            headers: BTreeMap::new(),
            body: payload.to_vec(),
        });
    };
    let top_string = |key: &str| -> Option<String> {
        match fields.get(key) {
            Some(JsonValue::String(value)) => Some(value.clone()),
            _ => None,
        }
    };
    let nested = |outer: &str, inner: &str| -> Option<String> {
        let JsonValue::Object(outer_map) = fields.get(outer)? else {
            return None;
        };
        match outer_map.get(inner) {
            Some(JsonValue::String(value)) => Some(value.clone()),
            _ => None,
        }
    };
    let http_string = |field: &str| -> Option<String> {
        let JsonValue::Object(context) = fields.get("requestContext")? else {
            return None;
        };
        let JsonValue::Object(http) = context.get("http")? else {
            return None;
        };
        match http.get(field) {
            Some(JsonValue::String(value)) => Some(value.clone()),
            _ => None,
        }
    };
    let method = http_string("method")
        .or_else(|| nested("requestContext", "method"))
        .or_else(|| nested("requestContext", "httpMethod"))
        .or_else(|| top_string("httpMethod"))
        .unwrap_or_else(|| String::from("POST"));
    let mut path = http_string("path")
        .or_else(|| top_string("rawPath"))
        .or_else(|| top_string("path"))
        .unwrap_or_else(|| String::from("/"));
    if !path.contains('?') {
        let query = extract_event_query(fields).map_err(|reason| {
            DomainError::new(ErrorKind::InvalidInput, "SERVERLESS_EVENT_INVALID", reason)
        })?;
        if let Some(query) = query {
            path.push('?');
            path.push_str(&query);
        }
    }
    let headers = extract_event_headers(fields);
    let encoded = matches!(fields.get("isBase64Encoded"), Some(JsonValue::Bool(true)));
    let body = match fields.get("body") {
        Some(JsonValue::String(text_value)) if encoded => {
            orion_crypto::decode_base64(text_value).map_err(|_error| {
                DomainError::new(
                    ErrorKind::Internal,
                    "SERVERLESS_EVENT_INVALID",
                    "invocation body is not valid base64",
                )
            })?
        }
        Some(JsonValue::String(text_value)) => text_value.clone().into_bytes(),
        _ => Vec::new(),
    };
    Ok(ServerlessRequest {
        method,
        path,
        headers,
        body,
    })
}

fn extract_event_headers(fields: &BTreeMap<String, JsonValue>) -> BTreeMap<String, String> {
    let mut headers = BTreeMap::new();
    if let Some(JsonValue::Object(map)) = fields.get("headers") {
        for (name, value) in map {
            if let JsonValue::String(text_value) = value {
                headers.insert(name.to_ascii_lowercase(), text_value.clone());
            }
        }
    }
    if let Some(JsonValue::Object(multi)) = fields.get("multiValueHeaders") {
        for (name, value) in multi {
            if let JsonValue::Array(items) = value {
                let lower = name.to_ascii_lowercase();
                let sep = if lower == "cookie" { "; " } else { ", " };
                let joined: Vec<&str> = items
                    .iter()
                    .filter_map(|v| match v {
                        JsonValue::String(s) => Some(s.as_str()),
                        _ => None,
                    })
                    .collect();
                if !joined.is_empty() {
                    headers.insert(lower, joined.join(sep));
                }
            }
        }
    }
    if let Some(JsonValue::Array(cookies)) = fields.get("cookies") {
        let joined: Vec<&str> = cookies
            .iter()
            .filter_map(|v| match v {
                JsonValue::String(s) if !s.is_empty() => Some(s.as_str()),
                _ => None,
            })
            .collect();
        if !joined.is_empty() {
            match headers.get_mut("cookie") {
                Some(existing) if !existing.is_empty() => {
                    existing.push_str("; ");
                    existing.push_str(&joined.join("; "));
                }
                _ => {
                    headers.insert(String::from("cookie"), joined.join("; "));
                }
            }
        }
    }
    headers
}

/// Serializes a [`ServerlessResponse`] as a Lambda v1/v2-compatible HTTP proxy JSON payload.
pub(crate) fn response_to_payload(response: &ServerlessResponse) -> Vec<u8> {
    let force_binary = should_base64_encode(response);
    let (body_text, encoded) = if force_binary {
        (orion_crypto::encode_base64(&response.body), true)
    } else {
        match std::str::from_utf8(&response.body) {
            Ok(text) => (text.to_owned(), false),
            Err(_) => (orion_crypto::encode_base64(&response.body), true),
        }
    };
    let mut cookies: Vec<&str> = Vec::new();
    let mut out = format!("{{\"statusCode\":{},\"headers\":{{", response.status);
    let mut first_hdr = true;
    for (name, value) in &response.headers {
        if name.eq_ignore_ascii_case("set-cookie") {
            for line in value.split('\n').map(|l| l.trim_end_matches('\r')).filter(|l| !l.is_empty()) {
                cookies.push(line);
            }
            continue;
        }
        if !first_hdr {
            out.push(',');
        }
        first_hdr = false;
        let _ = write!(out, "\"{}\":\"{}\"", json_escape(name), json_escape(value));
    }
    out.push('}');
    if !cookies.is_empty() {
        out.push_str(",\"cookies\":[");
        for (idx, c) in cookies.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            let _ = write!(out, "\"{}\"", json_escape(c));
        }
        out.push_str("],\"multiValueHeaders\":{\"set-cookie\":[");
        for (idx, c) in cookies.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            let _ = write!(out, "\"{}\"", json_escape(c));
        }
        out.push_str("]}");
    }
    let _ = write!(
        out,
        ",\"body\":\"{}\",\"isBase64Encoded\":{}}}",
        json_escape(&body_text),
        encoded
    );
    out.into_bytes()
}

fn should_base64_encode(response: &ServerlessResponse) -> bool {
    if response.body.is_empty() {
        return false;
    }
    let has_encoding = response.headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("content-encoding")
            && !v.trim().is_empty()
            && !v.trim().eq_ignore_ascii_case("identity")
    });
    if has_encoding {
        return true;
    }
    response.headers.iter().any(|(k, v)| {
        if !k.eq_ignore_ascii_case("content-type") {
            return false;
        }
        let essence = v.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
        essence.starts_with("image/")
            || essence.starts_with("audio/")
            || essence.starts_with("video/")
            || essence.starts_with("font/")
            || matches!(
                essence.as_str(),
                "application/octet-stream"
                    | "application/protobuf"
                    | "application/x-protobuf"
                    | "application/pdf"
                    | "application/zip"
                    | "application/gzip"
                    | "application/wasm"
            )
    })
}

fn extract_event_query(
    fields: &BTreeMap<String, JsonValue>,
) -> Result<Option<String>, &'static str> {
    if let Some(JsonValue::String(raw)) = fields.get("rawQueryString")
        && !raw.is_empty()
    {
        if raw.bytes().any(|b| b <= 0x1f || b == 0x7f) {
            return Err("rawQueryString contains invalid control characters");
        }
        return Ok(Some(raw.clone()));
    }
    if let Some(JsonValue::Object(multi)) = fields.get("multiValueQueryStringParameters") {
        let mut parts = Vec::new();
        for (name, value) in multi {
            if name.is_empty() {
                continue;
            }
            if let JsonValue::Array(items) = value {
                for item in items {
                    if let JsonValue::String(val) = item {
                        parts.push(format!(
                            "{}={}",
                            percent_encode_query(name),
                            percent_encode_query(val)
                        ));
                    }
                }
            }
        }
        if !parts.is_empty() {
            return Ok(Some(parts.join("&")));
        }
    }
    let Some(JsonValue::Object(params)) = fields.get("queryStringParameters") else {
        return Ok(None);
    };
    let mut parts = Vec::new();
    for (name, value) in params {
        if name.is_empty() {
            continue;
        }
        if let JsonValue::String(val) = value {
            parts.push(format!(
                "{}={}",
                percent_encode_query(name),
                percent_encode_query(val)
            ));
        }
    }
    Ok((!parts.is_empty()).then(|| parts.join("&")))
}

fn percent_encode_query(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(char::from(byte));
            }
            _ => {
                out.push('%');
                out.push(char::from(HEX[usize::from(byte >> 4)]));
                out.push(char::from(HEX[usize::from(byte & 0x0f)]));
            }
        }
    }
    out
}

pub(crate) fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{event_to_request, response_to_payload};
    use crate::serverless::ServerlessResponse;
    use std::collections::BTreeMap;

    #[test]
    fn decodes_lambda_v1_top_level_and_v2_cookies_and_encodes_binary_and_set_cookie() {
        let v1 = br#"{"httpMethod":"GET","path":"/v1/orders","multiValueHeaders":{"X-Tag":["a","b"]},"multiValueQueryStringParameters":{"id":["1","2"]}}"#;
        let req1 = event_to_request(v1).expect("v1 decoded");
        assert_eq!(req1.method, "GET");
        assert_eq!(req1.path, "/v1/orders?id=1&id=2");
        assert_eq!(req1.headers.get("x-tag").map(String::as_str), Some("a, b"));

        let v2 = br#"{"rawPath":"/me","requestContext":{"http":{"method":"GET"}},"cookies":["sid=1","theme=dark"]}"#;
        let req2 = event_to_request(v2).expect("v2 decoded");
        assert_eq!(req2.headers.get("cookie").map(String::as_str), Some("sid=1; theme=dark"));

        let mut hdrs = BTreeMap::new();
        hdrs.insert(String::from("content-encoding"), String::from("gzip"));
        hdrs.insert(String::from("set-cookie"), String::from("a=1\nb=2"));
        let resp = ServerlessResponse {
            status: 200,
            headers: hdrs,
            body: b"ascii-bytes".to_vec(),
        };
        let wire = String::from_utf8(response_to_payload(&resp)).expect("utf8 json");
        assert!(wire.contains("\"isBase64Encoded\":true"), "gzip forces base64: {wire}");
        assert!(wire.contains("\"cookies\":[\"a=1\",\"b=2\"]"), "v2 cookies array: {wire}");
        assert!(wire.contains("\"multiValueHeaders\":{\"set-cookie\":[\"a=1\",\"b=2\"]}"), "v1 multiValueHeaders: {wire}");
        assert!(!wire.contains("\"set-cookie\":\"a=1\\nb=2\""), "must not leak raw newline set-cookie");
    }
}
