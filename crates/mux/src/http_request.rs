//! Parsed HTTP request head and bounded body shared by the
//! resilience-gated socket server and the always-compiled route
//! policy handler types.

use std::collections::BTreeMap;

/// Parsed HTTP request head and bounded body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    /// HTTP method in upper case.
    pub method: String,
    /// Request target path.
    pub path: String,
    /// Lower-cased header map.
    pub headers: BTreeMap<String, String>,
    /// Raw request body.
    pub body: Vec<u8>,
    /// True when the request arrived over an HTTP/2 transport (ALPN or h2c).
    pub is_http2: bool,
}
