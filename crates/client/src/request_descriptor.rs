//! Typed outbound request descriptor for the HTTP client.
//!
//! A descriptor declares verb, target, query, headers, and body up
//! front and serializes deterministically into an
//! [`OperationCall`]: the operation
//! carries the full URL (query appended, percent-encoded), the
//! payload carries the JSON or form body bytes, and metadata carries
//! the verb (`method`), the declared headers, and the content type.
//! Descriptors stay closed over the enum; fetch paths accept validated custom tokens via [`OutboundVerb::parse_flexible`].

#[path = "request_descriptor_multipart.rs"]
mod multipart_impl;
use std::collections::BTreeMap;

use orion_contracts::{DomainError, ErrorKind, OperationCall};
use orion_resilience::RetryPolicy;

/// Declared outbound HTTP verb.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum OutboundVerb {
    /// Safe retrieval.
    Get,
    /// Creation with a body.
    Post,
    /// Replacement with a body.
    Put,
    /// Removal (body optional).
    Delete,
    /// Header-only retrieval (no response body).
    Head,
    /// Discovery of communication options.
    Options,
    /// Partial replacement with a body.
    Patch,
    /// Safe query with a body (RFC 10008).
    Query,
}

impl OutboundVerb {
    /// Returns the canonical uppercase verb token.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Delete => "DELETE",
            Self::Head => "HEAD",
            Self::Options => "OPTIONS",
            Self::Patch => "PATCH",
            Self::Query => "QUERY",
        }
    }

    /// Parses a verb token case-insensitively.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] for any token outside the declared verb set.
    pub fn parse(value: &str) -> Result<Self, DomainError> {
        const UNKNOWN: DomainError =
            DomainError::new(ErrorKind::InvalidInput, "FACADE_UNKNOWN_METHOD", "undeclared outbound verb");
        if value.eq_ignore_ascii_case("GET") {
            Ok(Self::Get)
        } else if value.eq_ignore_ascii_case("POST") {
            Ok(Self::Post)
        } else if value.eq_ignore_ascii_case("PUT") {
            Ok(Self::Put)
        } else if value.eq_ignore_ascii_case("DELETE") {
            Ok(Self::Delete)
        } else if value.eq_ignore_ascii_case("HEAD") {
            Ok(Self::Head)
        } else if value.eq_ignore_ascii_case("OPTIONS") {
            Ok(Self::Options)
        } else if value.eq_ignore_ascii_case("PATCH") {
            Ok(Self::Patch)
        } else if value.eq_ignore_ascii_case("QUERY") {
            Ok(Self::Query)
        } else {
            Err(UNKNOWN)
        }
    }

    /// Resolves a fetch-path verb token: canonical for declared verbs, else any RFC 9110 token uppercased (mutating downstream).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] for empty tokens, tokens
    /// over 32 bytes, or tokens containing non-token characters.
    pub fn parse_flexible(value: &str) -> Result<String, DomainError> {
        if let Ok(verb) = Self::parse(value) {
            return Ok(String::from(verb.as_str()));
        }
        let valid = !value.is_empty() && value.len() <= 32 && value.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'));
        if valid {
            Ok(value.to_ascii_uppercase())
        } else {
            Err(DomainError::new(ErrorKind::InvalidInput, "FACADE_UNKNOWN_METHOD", "undeclared outbound verb"))
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
enum DescriptorBody {
    None, Json(String), Form(Vec<(String, String)>), Xml(orion_codec::JsonValue), Cbor(orion_codec::JsonValue),
    Raw { content_type: String, bytes: Vec<u8> }, Multipart { fields: Vec<(String, String)>, files: Vec<UploadPart> },
}

/// One file part of a multipart outbound body. Header-bound fields
/// are sanitized at construction: CR/LF characters cannot reach the
/// wire through a part name, file name, or content type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadPart {
    /// Form field name the file is sent under.
    pub field_name: String,
    /// File name advertised in the part disposition.
    pub file_name: String,
    /// Part content type (defaults to `application/octet-stream`).
    pub content_type: String,
    /// Part body bytes.
    pub bytes: Vec<u8>,
}

impl UploadPart {
    /// Creates a part, replacing CR/LF in header-bound fields.
    #[must_use]
    pub fn new(field_name: impl Into<String>, file_name: impl Into<String>, bytes: Vec<u8>) -> Self {
        Self {
            field_name: sanitize_part_field(&field_name.into()),
            file_name: sanitize_part_field(&file_name.into()),
            content_type: String::from("application/octet-stream"),
            bytes,
        }
    }

    /// Overrides the part content type (sanitized like the names).
    #[must_use]
    pub fn with_content_type(mut self, content_type: impl Into<String>) -> Self {
        self.content_type = sanitize_part_field(&content_type.into());
        self
    }
}

fn sanitize_part_field(value: &str) -> String {
    value.chars().map(|ch| if ch == '\r' || ch == '\n' { '_' } else { ch }).collect()
}

/// Typed outbound request: verb, URL, query, headers, body, retry policy.
///
/// # Examples
///
/// ```
/// use orion_client::request_descriptor::{OutboundVerb, RequestDescriptor};
/// use orion_resilience::RetryPolicy;
///
/// let descriptor = RequestDescriptor::new(OutboundVerb::Post, "https://api.example.test/orders")
///     .query_param("dry_run", "true")
///     .header("x-trace", "on")
///     .json_body(r#"{"item":1}"#)
///     .with_retry(RetryPolicy::new(2, 10, 100));
/// let call = descriptor.to_operation_call();
/// assert_eq!(call.operation, "https://api.example.test/orders?dry_run=true");
/// assert_eq!(call.payload, br#"{"item":1}"#);
/// assert_eq!(call.metadata.get("method").map(String::as_str), Some("POST"));
/// ```
#[derive(Clone)]
pub struct RequestDescriptor {
    verb: OutboundVerb,
    url: String,
    query: Vec<(String, String)>,
    headers: Vec<(String, String)>,
    body: DescriptorBody,
    retry: Option<RetryPolicy>,
    retry_predicate: Option<orion_resilience::RetryPredicateFn>,
}

impl core::fmt::Debug for RequestDescriptor {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("RequestDescriptor")
            .field("verb", &self.verb)
            .field("url", &self.url)
            .field("query", &self.query)
            .field("headers", &self.headers)
            .field("body", &self.body)
            .field("retry", &self.retry)
            .field("retry_predicate_present", &self.retry_predicate.is_some())
            .finish()
    }
}

impl PartialEq for RequestDescriptor {
    fn eq(&self, other: &Self) -> bool {
        self.verb == other.verb
            && self.url == other.url
            && self.query == other.query
            && self.headers == other.headers
            && self.body == other.body
            && self.retry == other.retry
    }
}

impl RequestDescriptor {
    /// Creates an empty descriptor for `verb` against `url`.
    #[must_use]
    pub fn new(verb: OutboundVerb, url: impl Into<String>) -> Self {
        Self {
            verb,
            url: url.into(),
            query: Vec::new(),
            headers: Vec::new(),
            body: DescriptorBody::None,
            retry: None,
            retry_predicate: None,
        }
    }

    /// Appends one query pair (serialized in declaration order).
    #[must_use]
    pub fn query_param(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.query.push((key.into(), value.into()));
        self
    }

    /// Appends one request header.
    #[must_use]
    pub fn header(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((key.into(), value.into()));
        self
    }

    /// Sets a pre-rendered JSON body (`application/json` unless the
    /// caller declared its own content type header). Bodies are sent
    /// for any verb when declared, including `GET` (many servers
    /// ignore them).
    #[must_use]
    pub fn json_body(mut self, json: impl Into<String>) -> Self {
        self.body = DescriptorBody::Json(json.into());
        self
    }

    /// Sets a form body (serialized `application/x-www-form-urlencoded`).
    #[must_use]
    pub fn form_body(mut self, pairs: Vec<(String, String)>) -> Self {
        self.body = DescriptorBody::Form(pairs);
        self
    }

    /// Sets an XML body rendered from `value` with the XML codec at
    /// serialization time (`application/xml` unless the caller
    /// declared its own content type header). Values the codec
    /// cannot encode serialize to an empty body; validate inputs
    /// beforehand when that matters.
    #[must_use]
    pub fn xml_body(mut self, value: orion_codec::JsonValue) -> Self {
        self.body = DescriptorBody::Xml(value);
        self
    }

    /// Sets a CBOR body rendered from `value` with the CBOR codec at
    /// serialization time (`application/cbor` unless the caller
    /// declared its own content type header). Values the codec
    /// cannot encode serialize to an empty body; validate inputs
    /// beforehand when that matters.
    #[must_use]
    pub fn cbor_body(mut self, value: orion_codec::JsonValue) -> Self {
        self.body = DescriptorBody::Cbor(value);
        self
    }

    /// Sets a raw byte body with an explicit content type (still
    /// overridable by a declared `Content-Type` header, matching the
    /// other body kinds).
    #[must_use]
    pub fn raw_body(mut self, bytes: Vec<u8>, content_type: impl Into<String>) -> Self {
        self.body = DescriptorBody::Raw { content_type: content_type.into(), bytes };
        self
    }

    /// Appends one file part, switching the body to multipart form
    /// data (an existing non-multipart body is replaced).
    #[must_use]
    pub fn upload_part(mut self, part: UploadPart) -> Self {
        match &mut self.body {
            DescriptorBody::Multipart { files, .. } => files.push(part),
            _ => {
                self.body = DescriptorBody::Multipart { fields: Vec::new(), files: vec![part] };
            }
        }
        self
    }

    /// Replaces the multipart form fields sent alongside uploaded
    /// files (switches the body to multipart form data).
    #[must_use]
    pub fn multipart_fields(mut self, pairs: Vec<(String, String)>) -> Self {
        match &mut self.body {
            DescriptorBody::Multipart { fields, .. } => *fields = pairs,
            _ => {
                self.body = DescriptorBody::Multipart { fields: pairs, files: Vec::new() };
            }
        }
        self
    }

    /// Declares the per-call retry policy for transport failures.
    #[must_use]
    pub const fn with_retry(mut self, retry: RetryPolicy) -> Self {
        self.retry = Some(retry);
        self
    }

    /// Returns the declared verb.
    #[must_use]
    pub const fn verb(&self) -> OutboundVerb {
        self.verb
    }

    /// Sets the predicate consulted for every retry decision on
    /// this descriptor (the outbound transport-kinds default
    /// applies when unset).
    #[must_use]
    pub fn with_retry_predicate(mut self, predicate: orion_resilience::RetryPredicateFn) -> Self {
        self.retry_predicate = Some(predicate);
        self
    }

    /// Returns the declared retry predicate, if any.
    #[must_use]
    pub fn retry_predicate(&self) -> Option<orion_resilience::RetryPredicateFn> {
        self.retry_predicate.clone()
    }

    /// Returns the declared retry policy, if any.
    #[must_use]
    pub const fn retry(&self) -> Option<RetryPolicy> {
        self.retry
    }

    /// Serializes the descriptor into a transport-neutral call.
    #[must_use]
    pub fn to_operation_call(&self) -> OperationCall {
        let (base, fragment) = match self.url.split_once('#') {
            Some((head, tail)) => (head.to_string(), format!("#{tail}")),
            None => (self.url.clone(), String::new()),
        };
        let mut operation = base;
        if !self.query.is_empty() {
            let separator = if operation.contains('?') { '&' } else { '?' };
            operation.push(separator);
            let encoded: Vec<String> = self
                .query
                .iter()
                .map(|(key, value)| format!("{}={}", percent_encode(key), percent_encode(value)))
                .collect();
            operation.push_str(&encoded.join("&"));
        }
        operation.push_str(&fragment);
        let mut metadata: BTreeMap<String, String> = BTreeMap::new();
        for (key, value) in &self.headers {
            metadata.insert(key.clone(), value.clone());
        }
        metadata.insert(String::from("method"), String::from(self.verb.as_str()));
        let payload = match &self.body {
            DescriptorBody::None => Vec::new(),
            DescriptorBody::Json(text) => {
                insert_content_type(&mut metadata, "application/json");
                text.as_bytes().to_vec()
            }
            DescriptorBody::Form(pairs) => {
                insert_content_type(&mut metadata, "application/x-www-form-urlencoded");
                pairs
                    .iter()
                    .map(|(key, value)| format!("{}={}", percent_encode(key), percent_encode(value)))
                    .collect::<Vec<_>>()
                    .join("&")
                    .into_bytes()
            }
            DescriptorBody::Xml(value) => {
                insert_content_type(&mut metadata, "application/xml");
                orion_codec::encode_xml(value).map_or_else(|_e| Vec::new(), String::into_bytes)
            }
            DescriptorBody::Cbor(value) => {
                insert_content_type(&mut metadata, "application/cbor");
                orion_codec::encode_cbor(value).unwrap_or_default()
            }
            DescriptorBody::Raw { content_type, bytes } => {
                insert_content_type(&mut metadata, content_type);
                bytes.clone()
            }
            DescriptorBody::Multipart { fields, files } => {
                let (bytes, boundary) = multipart_impl::render_multipart(fields, files);
                let declared = metadata.keys().any(|key| key.eq_ignore_ascii_case("content-type"));
                if !declared {
                    metadata.insert(String::from("content-type"), format!("multipart/form-data; boundary={boundary}"));
                }
                bytes
            }
        };
        OperationCall { operation, payload, metadata }
    }
}

fn insert_content_type(metadata: &mut BTreeMap<String, String>, value: &str) {
    let declared = metadata.keys().any(|key| key.eq_ignore_ascii_case("content-type"));
    if !declared {
        metadata.insert(String::from("content-type"), String::from(value));
    }
}

/// Percent-encodes a value for safe inclusion in a URL component.
pub fn percent_encode(value: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        let unreserved =
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~');
        if unreserved {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use orion_resilience::RetryPolicy;

    use super::{OutboundVerb, RequestDescriptor};

    #[test]
    fn descriptor_serializes_query_form_and_headers() {
        let descriptor = RequestDescriptor::new(OutboundVerb::Post, "https://api.example.test/orders")
            .query_param("q", "a b&c")
            .header("x-trace", "on")
            .form_body(vec![
                (String::from("item"), String::from("1")),
                (String::from("note"), String::from("x y")),
            ])
            .with_retry(RetryPolicy::new(2, 10, 100));
        let call = descriptor.to_operation_call();
        assert_eq!(
            call.operation,
            "https://api.example.test/orders?q=a%20b%26c",
            "query pairs percent-encoded in declaration order"
        );
        assert_eq!(call.payload, b"item=1&note=x%20y");
        assert_eq!(call.metadata.get("method").map(String::as_str), Some("POST"));
        assert_eq!(call.metadata.get("x-trace").map(String::as_str), Some("on"));
        assert_eq!(
            call.metadata.get("content-type").map(String::as_str),
            Some("application/x-www-form-urlencoded")
        );
        assert_eq!(descriptor.retry(), Some(RetryPolicy::new(2, 10, 100)));
    }

    #[test]
    fn json_body_and_existing_query_separator() {
        let descriptor = RequestDescriptor::new(
            OutboundVerb::Get,
            "https://api.example.test/search?lang=en",
        )
        .query_param("page", "2")
        .json_body("{}");
        let call = descriptor.to_operation_call();
        assert_eq!(call.operation, "https://api.example.test/search?lang=en&page=2");
        assert_eq!(call.metadata.get("content-type").map(String::as_str), Some("application/json"));
    }

    #[test]
    fn query_is_inserted_before_fragment() {
        let descriptor = RequestDescriptor::new(
            OutboundVerb::Get,
            "https://api.example.test/items#section-2",
        )
        .query_param("page", "2");
        assert_eq!(
            descriptor.to_operation_call().operation,
            "https://api.example.test/items?page=2#section-2"
        );
    }

    #[test]
    fn undeclared_verbs_reject() {
        assert_eq!(OutboundVerb::parse("post"), Ok(OutboundVerb::Post));
        assert_eq!(OutboundVerb::parse("DELETE"), Ok(OutboundVerb::Delete));
        let err = OutboundVerb::parse("FETCH").expect_err("undeclared verb");
        assert_eq!(err.code(), "FACADE_UNKNOWN_METHOD");
        assert!(OutboundVerb::parse("").is_err(), "empty verb rejected");
        assert_eq!(OutboundVerb::parse_flexible("purge").expect("custom verb"), "PURGE", "custom tokens uppercased");
        assert_eq!(OutboundVerb::parse_flexible("post").expect("known verb"), "POST", "known verb canonical");
        assert!(OutboundVerb::parse_flexible("bad verb").is_err(), "space rejected");
        assert!(OutboundVerb::parse_flexible("").is_err(), "empty rejected");
    }
}
