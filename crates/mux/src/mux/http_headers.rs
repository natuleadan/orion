//! Header-aware HTTP dispatch for the protocol mux.
//!
//! The HTTP/2 flag comes from the transport handshake, never from wire headers
//! or the body, so a client cannot turn an HTTP/1.1 call into a gRPC call.

use std::collections::BTreeMap;

use orion_contracts::DomainError;
#[cfg(feature = "grpc")]
use orion_contracts::ErrorKind;
#[cfg(feature = "grpc")]
use orion_transport_grpc::{
    DEFAULT_MAX_GRPC_MESSAGE_BYTES, GrpcCompression, GrpcHttpProtocol, decode_grpc_frame,
    encode_grpc_frame, reject_http1_grpc,
};

use super::{HttpAdapterResponse, ProtocolMux};

/// Returns `true` for `application/grpc` with EOF, `+` or `;` as delimiter.
#[cfg(feature = "grpc")]
fn grpc_content_type_matches(value: &str) -> bool {
    let lowered = value.to_ascii_lowercase();
    let Some(rest) = lowered.strip_prefix("application/grpc") else {
        return false;
    };
    rest.is_empty() || rest.starts_with('+') || rest.starts_with(';')
}

impl ProtocolMux {
    /// Selects an HTTP adapter using headers as well as method and path.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::collections::BTreeMap;
    /// use orion_mux::ProtocolMux;
    ///
    /// let mux = ProtocolMux::new();
    /// assert_eq!(mux.route_http_with_headers("POST", "/x", &BTreeMap::new()), None);
    /// ```
    #[must_use]
    pub fn route_http_with_headers(
        &self,
        method: &str,
        path: &str,
        headers: &BTreeMap<String, String>,
    ) -> Option<&'static str> {
        #[cfg(not(feature = "grpc"))]
        let _ = headers;
        #[cfg(feature = "grpc")]
        if method.eq_ignore_ascii_case("POST")
            && headers
                .get("content-type")
                .is_some_and(|value| grpc_content_type_matches(value))
        {
            return Some("grpc");
        }
        self.route_http(method, path, None)
    }

    /// Dispatches a gRPC request when its content-type matches, using the
    /// transport-trusted HTTP version; other requests are left to normal dispatch.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::collections::BTreeMap;
    /// use orion_mux::{HttpTransportVersion, ProtocolMux};
    ///
    /// let mux = ProtocolMux::new();
    /// let headers = BTreeMap::new();
    /// assert!(mux
    ///     .dispatch_http_with_headers("POST", b"", &headers, HttpTransportVersion::Http2)
    ///     .is_none());
    /// ```
    ///
    /// # Errors
    ///
    /// Returns the adapter error when a matched adapter rejects the request.
    pub fn dispatch_http_with_headers(
        &self,
        method: &str,
        body: &[u8],
        headers: &BTreeMap<String, String>,
        version: crate::HttpTransportVersion,
    ) -> Option<Result<HttpAdapterResponse, DomainError>> {
        #[cfg(not(feature = "grpc"))]
        let _ = (method, body, headers, version);
        #[cfg(feature = "grpc")]
        if method.eq_ignore_ascii_case("POST")
            && headers
                .get("content-type")
                .is_some_and(|value| grpc_content_type_matches(value))
        {
            let protocol = if version == crate::HttpTransportVersion::Http2 {
                GrpcHttpProtocol::Http2
            } else {
                GrpcHttpProtocol::Http1
            };
            if reject_http1_grpc(protocol).is_err() {
                return Some(Err(DomainError::new(
                    ErrorKind::InvalidInput,
                    "GRPC_HTTP1_REJECTED",
                    "gRPC requires HTTP/2",
                )));
            }
            let Ok((_compressed, payload)) = decode_grpc_frame(body, DEFAULT_MAX_GRPC_MESSAGE_BYTES)
            else {
                return Some(Err(DomainError::new(
                    ErrorKind::InvalidInput,
                    "GRPC_BAD_FRAME",
                    "invalid gRPC frame",
                )));
            };
            let Ok(framed) = encode_grpc_frame(
                GrpcCompression::Uncompressed,
                payload,
                DEFAULT_MAX_GRPC_MESSAGE_BYTES,
            ) else {
                return Some(Err(DomainError::new(
                    ErrorKind::InvalidInput,
                    "GRPC_FRAME_TOO_LARGE",
                    "gRPC frame exceeds cap",
                )));
            };
            let mut response_headers = BTreeMap::new();
            response_headers.insert(String::from("content-type"), String::from("application/grpc"));
            response_headers.insert(String::from("grpc-status"), String::from("0"));
            return Some(Ok(HttpAdapterResponse {
                status: 200,
                body: framed,
                headers: response_headers,
            }));
        }
        None
    }
}
