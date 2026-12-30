//! Compile-time shared client-server endpoint contract (`#![no_std]` + `alloc`).

#[cfg(feature = "alloc")]
use alloc::string::String;

use crate::schema::SchemaDescriptor;

/// HTTP method bound to a typed [`EndpointContract`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EndpointMethod {
    /// `GET`.
    Get,
    /// `POST`.
    Post,
    /// `PUT`.
    Put,
    /// `PATCH`.
    Patch,
    /// `DELETE`.
    Delete,
    /// `HEAD`.
    Head,
    /// `OPTIONS`.
    Options,
    /// `QUERY` (RFC 10008).
    Query,
}

impl EndpointMethod {
    /// Returns the uppercase HTTP method token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
            Self::Head => "HEAD",
            Self::Options => "OPTIONS",
            Self::Query => "QUERY",
        }
    }
}

/// Compile-time endpoint contract shared between server routes and outbound clients.
pub trait EndpointContract {
    /// HTTP method for this endpoint.
    const METHOD: EndpointMethod;
    /// Path template (e.g. `"/v1/orders/:id"`).
    const PATH: &'static str;
    /// Wire content type (default `"application/json"`).
    const CONTENT_TYPE: &'static str = "application/json";
    /// Typed request payload model.
    type Request;
    /// Typed response payload model.
    type Response;

    /// Optional static request schema contract.
    #[must_use]
    fn request_schema() -> Option<&'static SchemaDescriptor> {
        None
    }

    /// Optional static response schema contract.
    #[must_use]
    fn response_schema() -> Option<&'static SchemaDescriptor> {
        None
    }
}

/// Interpolates `:param` segments in `template` using percent-encoded `params`.
#[cfg(feature = "alloc")]
#[must_use]
pub fn format_endpoint_path(template: &str, params: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(template.len());
    for (idx, seg) in template.split('/').enumerate() {
        if idx > 0 {
            out.push('/');
        }
        if let Some(key) = seg.strip_prefix(':')
            && let Some((_, val)) = params.iter().find(|(k, _)| *k == key)
        {
            encode_path_segment(val, &mut out);
        } else {
            out.push_str(seg);
        }
    }
    out
}

#[cfg(feature = "alloc")]
fn encode_path_segment(raw: &str, out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    if raw == "." {
        out.push_str("%2E");
        return;
    }
    if raw == ".." {
        out.push_str("%2E%2E");
        return;
    }
    for byte in raw.bytes() {
        let unreserved =
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~');
        if unreserved {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0F)]));
        }
    }
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use super::{EndpointContract, EndpointMethod, format_endpoint_path};

    struct GetOrder;
    impl EndpointContract for GetOrder {
        const METHOD: EndpointMethod = EndpointMethod::Get;
        const PATH: &'static str = "/v1/orders/:id/items/:item";
        type Request = ();
        type Response = ();
    }

    #[test]
    fn endpoint_contract_formats_and_escapes_path_params() {
        assert_eq!(GetOrder::METHOD.as_str(), "GET");
        let path = format_endpoint_path(GetOrder::PATH, &[("id", "ord/42"), ("item", "a b")]);
        assert_eq!(path, "/v1/orders/ord%2F42/items/a%20b");
    }
}
