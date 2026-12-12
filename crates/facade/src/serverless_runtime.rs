//! Vendor-neutral serverless HTTP polling runtime loop over [`ServerlessApp`].
//!
//! Drives a runtime invocation endpoint (`ORION_SERVERLESS_RUNTIME_API` or a
//! custom [`ServerlessRuntimeConfig`]) directly over plain blocking HTTP:
//! poll `/next`, map the structured HTTP proxy event onto
//! [`ServerlessRequest`], dispatch through the modelled `handle` path, and
//! post the response or invocation error back. No external runtime SDK enters
//! the framework.
//!
//! Trace correlation flows through standard inbound request headers
//! (`traceparent`, `x-correlation-id`) into [`orion_contracts::CallContext`]
//! rather than mutating process-wide environment variables (forbidden under
//! `unsafe_code = "forbid"` in Rust edition 2024).
//!
//! The runtime endpoint answers `/next` with a `Content-Length` body; this
//! client reads to EOF under `Connection: close` and does not decode chunked
//! transfer encoding. Event query strings (`rawQueryString` or sorted
//! `queryStringParameters`) are appended onto the mapped path when the
//! target carries no explicit query, forwarding parameters into pipeline
//! matching and validation.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::serverless::{ServerlessApp, ServerlessRequest, ServerlessResponse};

/// Protocol settings for polling a generic serverless invocation endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerlessRuntimeConfig {
    base_path: String,
    request_id_header: String,
    invocation_id_header: String,
}

impl Default for ServerlessRuntimeConfig {
    fn default() -> Self {
        Self {
            base_path: String::from("/runtime/invocation"),
            request_id_header: String::from("x-runtime-request-id"),
            invocation_id_header: String::from("x-runtime-invocation-id"),
        }
    }
}

impl ServerlessRuntimeConfig {
    /// Creates a configuration with Orion's default vendor-neutral endpoints
    /// and correlation headers.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Overrides the base path prefix used for `/next`, `/response`, and
    /// `/error` calls.
    #[must_use]
    pub fn with_base_path(mut self, base_path: impl Into<String>) -> Self {
        self.base_path = base_path.into();
        self
    }

    /// Overrides the header name carrying the invocation request identifier.
    #[must_use]
    pub fn with_request_id_header(mut self, header: impl Into<String>) -> Self {
        self.request_id_header = header.into();
        self
    }

    /// Overrides the optional invocation identifier header echoed back on
    /// completion.
    #[must_use]
    pub fn with_invocation_id_header(mut self, header: impl Into<String>) -> Self {
        self.invocation_id_header = header.into();
        self
    }

    /// Returns the configured base path prefix.
    #[must_use]
    pub fn base_path(&self) -> &str {
        &self.base_path
    }

    /// Returns the header name carrying the invocation request identifier.
    #[must_use]
    pub fn request_id_header(&self) -> &str {
        &self.request_id_header
    }

    /// Returns the optional invocation identifier header name.
    #[must_use]
    pub fn invocation_id_header(&self) -> &str {
        &self.invocation_id_header
    }
}

impl ServerlessApp {
    /// Runs the generic serverless polling loop with default protocol
    /// settings for at most `max_invocations` against `runtime_api`
    /// (`host:port` with optional `http://` prefix).
    ///
    /// # Errors
    ///
    /// Returns `DomainError` (`SERVERLESS_RUNTIME_UNAVAILABLE`) when the
    /// runtime endpoint cannot be reached, answers non-success, or omits
    /// the invocation request id header.
    pub async fn run_runtime_loop(
        &self,
        runtime_api: &str,
        max_invocations: u64,
    ) -> Result<(), orion_contracts::DomainError> {
        self.run_runtime_loop_with_config(
            runtime_api,
            max_invocations,
            &ServerlessRuntimeConfig::default(),
        )
        .await
    }

    /// Runs the serverless polling loop with a custom [`ServerlessRuntimeConfig`]
    /// for at most `max_invocations` against `runtime_api`.
    ///
    /// Each iteration fetches the next invocation event, maps a structured
    /// HTTP proxy event onto [`ServerlessRequest`] (any other payload is
    /// delivered as a direct `POST /` invocation with the raw body), dispatches
    /// it through [`ServerlessApp::handle`], and posts the response back. Event
    /// mapping failures are reported through the invocation error endpoint
    /// instead of fabricating a response. Transport failures abort the loop
    /// with `Err`, matching a runtime process exit.
    ///
    /// Termination and blocking: the loop performs blocking socket IO on the
    /// calling thread between handler invocations, so a dedicated worker should
    /// drive it from its main entry point (for example `block_on` or
    /// `spawn_blocking` at the composition root). No socket read timeout is set
    /// because `/next` may stay open indefinitely between events.
    ///
    /// # Errors
    ///
    /// Returns `DomainError` (`SERVERLESS_RUNTIME_UNAVAILABLE`) when the
    /// runtime endpoint cannot be reached, answers non-success, or omits
    /// the configured request id header.
    pub async fn run_runtime_loop_with_config(
        &self,
        runtime_api: &str,
        max_invocations: u64,
        config: &ServerlessRuntimeConfig,
    ) -> Result<(), orion_contracts::DomainError> {
        let endpoint = runtime_api.strip_prefix("http://").unwrap_or(runtime_api);
        let base_path = config.base_path().trim_end_matches('/');
        let next_path = format!("{base_path}/next");

        for _ in 0..max_invocations {
            let (status, headers, payload) =
                runtime_http_request(endpoint, "GET", &next_path, &[], &[])?;
            if !(200..300).contains(&status) {
                return Err(runtime_unavailable_now("runtime api next invocation failed"));
            }
            let header = |name: &str| {
                headers
                    .iter()
                    .find(|(key, _)| key.eq_ignore_ascii_case(name))
                    .map(|(_, value)| value.clone())
            };
            let Some(request_id) = header(config.request_id_header()) else {
                return Err(runtime_unavailable_now("runtime api omitted the request id header"));
            };
            let invocation_id = header(config.invocation_id_header());
            let echo = invocation_echo(config.invocation_id_header(), invocation_id.as_deref());
            match event_to_request(&payload) {
                Ok(request) => {
                    let response = self.handle(request).await;
                    let body = response_to_payload(&response);
                    let response_path = format!("{base_path}/{request_id}/response");
                    let (posted, _, _) =
                        runtime_http_request(endpoint, "POST", &response_path, &echo, &body)?;
                    if !(200..300).contains(&posted) {
                        return Err(runtime_unavailable_now(
                            "runtime api rejected the invocation response",
                        ));
                    }
                }
                Err(error) => {
                    let body = invocation_error_payload(&error);
                    let error_path = format!("{base_path}/{request_id}/error");
                    let (posted, _, _) =
                        runtime_http_request(endpoint, "POST", &error_path, &echo, &body)?;
                    if !(200..300).contains(&posted) {
                        return Err(runtime_unavailable_now(
                            "runtime api rejected the invocation error",
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    /// Runs [`ServerlessApp::run_runtime_loop`] against the endpoint in
    /// the `ORION_SERVERLESS_RUNTIME_API` environment variable.
    ///
    /// # Errors
    ///
    /// Returns `DomainError` (`SERVERLESS_RUNTIME_API_MISSING`) when the
    /// variable is unset, plus the loop errors documented on
    /// [`ServerlessApp::run_runtime_loop`].
    pub async fn run_runtime_loop_from_env(
        &self,
        max_invocations: u64,
    ) -> Result<(), orion_contracts::DomainError> {
        let endpoint = std::env::var("ORION_SERVERLESS_RUNTIME_API").map_err(|_error| {
            orion_contracts::DomainError::new(
                orion_contracts::ErrorKind::Internal,
                "SERVERLESS_RUNTIME_API_MISSING",
                "ORION_SERVERLESS_RUNTIME_API is not set",
            )
        })?;
        self.run_runtime_loop(&endpoint, max_invocations).await
    }
}

fn runtime_unavailable_now(message: &'static str) -> orion_contracts::DomainError {
    orion_contracts::DomainError::new(
        orion_contracts::ErrorKind::Internal,
        "SERVERLESS_RUNTIME_UNAVAILABLE",
        message,
    )
}

fn invocation_echo(header_name: &str, invocation_id: Option<&str>) -> Vec<(String, String)> {
    match invocation_id {
        Some(id) => vec![(String::from(header_name), String::from(id))],
        None => Vec::new(),
    }
}

type RuntimeResponse = (u16, Vec<(String, String)>, Vec<u8>);

/// One blocking HTTP/1.1 exchange against the runtime endpoint.
fn runtime_http_request(
    endpoint: &str,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Result<RuntimeResponse, orion_contracts::DomainError> {
    use std::io::{Read as _, Write as _};

    let mut stream = std::net::TcpStream::connect(endpoint)
        .map_err(|_error| runtime_unavailable_now("runtime api connection failed"))?;
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {endpoint}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (name, value) in headers {
        request.push_str(name);
        request.push_str(": ");
        request.push_str(value);
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    stream
        .write_all(request.as_bytes())
        .and_then(|()| stream.write_all(body))
        .map_err(|_error| runtime_unavailable_now("runtime api request write failed"))?;
    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .map_err(|_error| runtime_unavailable_now("runtime api response read failed"))?;
    let split = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| runtime_unavailable_now("runtime api response was malformed"))?;
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or_default();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|token| token.parse().ok())
        .ok_or_else(|| runtime_unavailable_now("runtime api response was malformed"))?;
    let response_headers = lines
        .filter_map(|line| {
            let (name, value) = line.split_once(':')?;
            Some((name.trim().to_owned(), value.trim().to_owned()))
        })
        .collect();
    Ok((status, response_headers, raw[split + 4..].to_vec()))
}

/// Maps one runtime invocation payload onto a modelled request.
fn event_to_request(
    payload: &[u8],
) -> Result<ServerlessRequest, orion_contracts::DomainError> {
    use orion_codec::json::JsonValue;

    let text = std::str::from_utf8(payload).map_err(|_error| {
        orion_contracts::DomainError::new(
            orion_contracts::ErrorKind::Internal,
            "SERVERLESS_EVENT_INVALID",
            "invocation payload is not utf-8",
        )
    })?;
    let parsed = orion_codec::json::parse_json(text).map_err(|_error| {
        orion_contracts::DomainError::new(
            orion_contracts::ErrorKind::Internal,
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
    let nested = |outer: &str, inner: &str| -> Option<String> {
        let JsonValue::Object(outer_map) = fields.get(outer)? else { return None };
        match outer_map.get(inner) {
            Some(JsonValue::String(value)) => Some(value.clone()),
            _ => None,
        }
    };
    let http_string = |field: &str| -> Option<String> {
        let JsonValue::Object(context) = fields.get("requestContext")? else { return None };
        let JsonValue::Object(http) = context.get("http")? else { return None };
        match http.get(field) {
            Some(JsonValue::String(value)) => Some(value.clone()),
            _ => None,
        }
    };
    let method = http_string("method")
        .or_else(|| nested("requestContext", "method"))
        .or_else(|| nested("requestContext", "httpMethod"))
        .unwrap_or_else(|| String::from("POST"));
    let mut path = http_string("path")
        .or_else(|| match fields.get("rawPath") {
            Some(JsonValue::String(value)) => Some(value.clone()),
            _ => None,
        })
        .unwrap_or_else(|| String::from("/"));
    if !path.contains('?') {
        let query = extract_event_query(fields).map_err(|reason| {
            orion_contracts::DomainError::new(
                orion_contracts::ErrorKind::InvalidInput,
                "SERVERLESS_EVENT_INVALID",
                reason,
            )
        })?;
        if let Some(query) = query {
            path.push('?');
            path.push_str(&query);
        }
    }
    let mut headers = BTreeMap::new();
    if let Some(JsonValue::Object(map)) = fields.get("headers") {
        for (name, value) in map {
            if let JsonValue::String(text_value) = value {
                headers.insert(name.to_ascii_lowercase(), text_value.clone());
            }
        }
    }
    let encoded = matches!(fields.get("isBase64Encoded"), Some(JsonValue::Bool(true)));
    let body = match fields.get("body") {
        Some(JsonValue::String(text_value)) if encoded => {
            orion_crypto::decode_base64(text_value).map_err(|_error| {
                orion_contracts::DomainError::new(
                    orion_contracts::ErrorKind::Internal,
                    "SERVERLESS_EVENT_INVALID",
                    "invocation body is not valid base64",
                )
            })?
        }
        Some(JsonValue::String(text_value)) => text_value.clone().into_bytes(),
        _ => Vec::new(),
    };
    Ok(ServerlessRequest { method, path, headers, body })
}

/// Serializes a modelled response as a structured HTTP proxy payload.
fn response_to_payload(response: &ServerlessResponse) -> Vec<u8> {
    let (body_text, encoded) = match std::str::from_utf8(&response.body) {
        Ok(text) => (text.to_owned(), false),
        Err(_) => (orion_crypto::encode_base64(&response.body), true),
    };
    let mut out = format!(
        "{{\"statusCode\":{},\"headers\":{{",
        response.status
    );
    for (index, (name, value)) in response.headers.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        let _ = write!(out, "\"{}\":\"{}\"", json_escape(name), json_escape(value));
    }
    let _ = write!(
        out,
        "}},\"body\":\"{}\",\"isBase64Encoded\":{}}}",
        json_escape(&body_text),
        encoded
    );
    out.into_bytes()
}

/// Resolves non-empty query strings from `rawQueryString` or `queryStringParameters`.
fn extract_event_query(
    fields: &BTreeMap<String, orion_codec::json::JsonValue>,
) -> Result<Option<String>, &'static str> {
    use orion_codec::json::JsonValue;
    if let Some(JsonValue::String(raw)) = fields.get("rawQueryString")
        && !raw.is_empty()
    {
        if raw.bytes().any(|b| b <= 0x1f || b == 0x7f) {
            return Err("rawQueryString contains invalid control characters");
        }
        return Ok(Some(raw.clone()));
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

fn invocation_error_payload(error: &orion_contracts::DomainError) -> Vec<u8> {
    format!(
        "{{\"errorMessage\":\"{}\",\"errorType\":\"Runtime.UnknownReason\",\"stackTrace\":[]}}",
        json_escape(&error.to_string())
    )
    .into_bytes()
}

fn json_escape(input: &str) -> String {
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
