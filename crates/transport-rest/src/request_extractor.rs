//! Consumer-defined request extractors without proc-macros.
//!
//! A consumer type implements [`RequestExtractor`] once and callers compose
//! it like any built-in extractor. Extraction borrows the
//! already-buffered request and a [`SharedBody`] capture, so any
//! number of extractors run over the same request without ever
//! consuming the body twice; capture once and call
//! [`RequestExtractor::extract`] directly when running several extractors
//! (the [`run_extractor`] helper captures per call).
//! [`TransformedQueryParam`] adapts an existing [`ValueTransformer`]
//! over a named query parameter; instance-state extraction is available
//! opt-in through [`ConfiguredExtractor`] and [`run_configured_extractor`],
//! which share one [`SharedBody`] capture without a consumer newtype.

#[path = "request_extractor_configured.rs"]
mod configured;
pub use configured::{ConfiguredExtractor, Stateless, run_configured_extractor};

use core::convert::Infallible;

use orion_codec::{JsonValue, parse_json, validate::validate_json};
use orion_contracts::{DomainError, ErrorKind, PageRequest, SchemaDescriptor};

use crate::error::RestError;
use crate::extract::{SharedBody, cookie_value};
use crate::http_types::HttpRequest;
use crate::params::{ValueTransformer, parse_int};
use crate::router::parse_query_strict;

/// Consumer-implemented extraction from a buffered request.
///
/// # Examples
///
/// ```
/// use orion_transport_rest::RestError;
/// use orion_transport_rest::extract::SharedBody;
/// use orion_transport_rest::request_extractor::{RequestExtractor, run_extractor};
/// use orion_transport_rest::{HttpMethod, HttpRequest};
///
/// #[derive(Debug, PartialEq, Eq)]
/// struct RequestId(String);
///
/// impl RequestExtractor for RequestId {
///     type Output = Self;
///     type Rejection = RestError;
///
///     fn extract(
///         request: &HttpRequest,
///         _body: &SharedBody,
///     ) -> Result<Self::Output, Self::Rejection> {
///         request
///             .header("x-request-id")
///             .map(|value| Self(String::from(value)))
///             .ok_or(RestError::BadRequest("missing request id"))
///     }
/// }
///
/// let request = HttpRequest::new(
///     HttpMethod::Get,
///     "/items",
///     "",
///     &[(String::from("x-request-id"), String::from("req-1"))],
///     b"",
///     0,
/// );
/// assert_eq!(
///     run_extractor::<RequestId>(&request),
///     Ok(RequestId(String::from("req-1")))
/// );
/// ```
pub trait RequestExtractor: Sized {
    /// Value produced by a successful extraction.
    type Output;
    /// Rejection produced when extraction cannot proceed.
    type Rejection: core::error::Error + Send + Sync + 'static;

    /// Extracts the output value from the buffered request and body.
    ///
    /// # Errors
    ///
    /// Returns the extractor's [`RequestExtractor::Rejection`] when extraction fails.
    fn extract(
        request: &HttpRequest,
        body: &SharedBody,
    ) -> Result<Self::Output, Self::Rejection>;
}

/// Runs one extractor over a freshly captured shared body.
///
/// Capturing copies the buffered body once per call; callers running
/// several extractors over one request should capture a single
/// [`SharedBody`] and call [`RequestExtractor::extract`] directly.
///
/// # Errors
///
/// Propagates the extractor's [`RequestExtractor::Rejection`].
pub fn run_extractor<T: RequestExtractor>(
    request: &HttpRequest,
) -> Result<T::Output, T::Rejection> {
    let body = SharedBody::from_request(request);
    T::extract(request, &body)
}

impl RequestExtractor for SharedBody {
    type Output = Self;
    type Rejection = Infallible;

    fn extract(_request: &HttpRequest, body: &SharedBody) -> Result<Self::Output, Self::Rejection> {
        Ok(body.clone())
    }
}

impl RequestExtractor for Vec<u8> {
    type Output = Self;
    type Rejection = Infallible;

    fn extract(_request: &HttpRequest, body: &SharedBody) -> Result<Self::Output, Self::Rejection> {
        Ok(body.raw_bytes().to_vec())
    }
}

impl RequestExtractor for String {
    type Output = Self;
    type Rejection = RestError;

    /// Extracts the body as UTF-8 text.
    ///
    /// # Errors
    ///
    /// Returns [`RestError::BadRequest`] when the body is not UTF-8.
    fn extract(_request: &HttpRequest, body: &SharedBody) -> Result<Self::Output, Self::Rejection> {
        core::str::from_utf8(body.raw_bytes())
            .map(String::from)
            .map_err(|_err| RestError::BadRequest("body is not utf-8 text"))
    }
}

/// Query parameter validated through a [`ValueTransformer`].
///
/// A missing parameter is fed to the pipe as empty input, so a pipe
/// configured with [`ValueTransformer::with_default`] supplies its fallback;
/// otherwise the pipe's own rejection applies. Present-but-empty or
/// whitespace-only values take the same empty-input branch as a
/// missing parameter. Duplicated or malformed query parameters
/// reject through the strict query parser first.
///
/// Instance-state extraction is available through [`ConfiguredExtractor`]
/// and [`run_configured_extractor`] without a consumer newtype.
///
/// # Examples
///
/// ```
/// use orion_transport_rest::request_extractor::TransformedQueryParam;
/// use orion_transport_rest::{HttpMethod, HttpRequest, parse_int};
///
/// let request = HttpRequest::new(HttpMethod::Get, "/items", "page=3", &[], b"", 0);
/// let extractor = TransformedQueryParam::new("page", parse_int::<String>());
/// assert_eq!(extractor.extract(&request), Ok(3));
/// ```
#[derive(Debug, Clone, Copy)]
pub struct TransformedQueryParam<T, U> {
    name: &'static str,
    pipe: ValueTransformer<T, U>,
}

impl<T, U> TransformedQueryParam<T, U> {
    /// Creates a piped extractor for the named query parameter.
    #[must_use]
    pub const fn new(name: &'static str, pipe: ValueTransformer<T, U>) -> Self {
        Self { name, pipe }
    }

    /// Returns the query parameter name.
    #[must_use] pub const fn name(&self) -> &'static str { self.name }
}

impl<T, U> TransformedQueryParam<T, U>
where
    U: Clone,
{
    /// Runs this extractor against one request.
    ///
    /// # Errors
    ///
    /// Returns [`RestError::BadRequest`] for malformed queries, missing
    /// parameters without a pipe default, or pipe conversion failures.
    pub fn extract(&self, request: &HttpRequest) -> Result<U, RestError> {
        let query = parse_query_strict(request.query())?;
        let raw = query.get(self.name).map_or("", String::as_str);
        self.pipe.parse(raw)
    }
}

/// Pagination window extracted from `offset`/`limit` query parameters.
///
/// Missing parameters take defaults (`offset`
/// [`PaginationQuery::DEFAULT_OFFSET`], `limit`
/// [`PaginationQuery::DEFAULT_LIMIT`]); present values are validated
/// through the same pipes as any query parameter and must satisfy
/// [`PageRequest::new`] against [`PaginationQuery::MAX_LIMIT`].
///
/// # Examples
///
/// ```
/// use orion_transport_rest::request_extractor::{PaginationQuery, run_extractor};
/// use orion_transport_rest::{HttpMethod, HttpRequest};
///
/// let request = HttpRequest::new(HttpMethod::Get, "/items", "offset=5&limit=10", &[], b"", 0);
/// let page = run_extractor::<PaginationQuery>(&request).expect("valid window");
/// assert_eq!((page.offset(), page.limit()), (5, 10));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaginationQuery {
    request: PageRequest,
    page: Option<u64>,
    sorts: Vec<(String, bool)>,
    keyset: Option<orion_contracts::KeysetCursor>,
}

impl PaginationQuery {
    /// Maximum accepted page size.
    pub const MAX_LIMIT: u64 = PageRequest::DEFAULT_MAX_LIMIT;
    /// Page size applied when `limit` is absent.
    pub const DEFAULT_LIMIT: u64 = 100;
    /// Item offset applied when `offset` is absent.
    pub const DEFAULT_OFFSET: u64 = 0;

    /// Returns the validated pagination request.
    #[must_use]
    pub const fn request(&self) -> PageRequest { self.request }

    /// Returns the zero-based item offset.
    #[must_use]
    pub const fn offset(&self) -> u64 { self.request.offset() }

    /// Returns the effective page limit.
    #[must_use]
    pub const fn limit(&self) -> u64 { self.request.limit() }

    /// Returns the 1-based page number in page mode, when supplied.
    #[must_use] pub const fn page(&self) -> Option<u64> { self.page }
    /// Returns validated sorts as `(field, descending)` pairs.
    #[must_use] pub fn sorts(&self) -> &[(String, bool)] { &self.sorts }


    pub(crate) fn from_parts(request: PageRequest, page: Option<u64>, sorts: Vec<(String, bool)>, keyset: Option<orion_contracts::KeysetCursor>) -> Self { Self { request, page, sorts, keyset } }

    /// Returns the keyset position when a v2 cursor was supplied.
    #[must_use] pub const fn keyset(&self) -> Option<orion_contracts::KeysetCursor> { self.keyset }
}

impl RequestExtractor for PaginationQuery {
    type Output = Self;
    type Rejection = RestError;

    /// Extracts and validates the pagination window.
    ///
    /// # Errors
    ///
    /// Returns [`RestError::BadRequest`] for malformed or negative
    /// parameters, a zero limit, or a limit above
    /// [`PaginationQuery::MAX_LIMIT`].
    fn extract(request: &HttpRequest, body: &SharedBody) -> Result<Self::Output, Self::Rejection> {
        extract_pagination(request, body, Self::MAX_LIMIT, Self::DEFAULT_LIMIT)
    }
}

/// Extracts and validates a pagination window under caller-chosen bounds.
///
/// # Errors
///
/// Returns [`RestError::BadRequest`] for malformed or negative
/// parameters, a zero limit, or a limit above `max_limit`.
pub(crate) fn extract_pagination(request: &HttpRequest, _body: &SharedBody, max_limit: u64, default_limit: u64) -> Result<PaginationQuery, RestError> {
        let default_offset = i64::try_from(PaginationQuery::DEFAULT_OFFSET)
            .map_err(|_conversion| RestError::BadRequest("invalid pagination offset"))?;
        let offset = TransformedQueryParam::new("offset", parse_int::<String>().with_default(default_offset))
            .extract(request)?;
        let default_limit = i64::try_from(default_limit)
            .map_err(|_conversion| RestError::BadRequest("invalid pagination limit"))?;
        let limit = TransformedQueryParam::new("limit", parse_int::<String>().with_default(default_limit))
            .extract(request)?;
        let offset = u64::try_from(offset)
            .map_err(|_err| RestError::BadRequest("invalid pagination offset"))?;
        if offset > orion_contracts::MAX_OFFSET {
            return Err(RestError::BadRequest("pagination offset exceeds maximum"));
        }
        let limit =
            u64::try_from(limit).map_err(|_err| RestError::BadRequest("invalid pagination limit"))?;
        if limit == 0 {
            return Err(RestError::BadRequest("pagination limit must be at least 1"));
        }
        if limit > max_limit {
            return Err(RestError::BadRequest("pagination limit exceeds maximum page size"));
        }
        let request = PageRequest::new(offset, limit, max_limit)
            .map_err(|_err| RestError::BadRequest("invalid pagination parameters"))?;
        Ok(PaginationQuery { request, page: None, sorts: Vec::new(), keyset: None })
    }

/// Required cookie extractor with decided 400 semantics.
///
/// A missing cookie is a client error (`400`), unlike the
/// [`cookie_value`] free function which reports absence as `None`.
/// A present bare cookie name yields an empty value, so non-emptiness
/// validation remains the consumer's job. Like [`TransformedQueryParam`],
/// this is an instance extractor: use [`ConfiguredExtractor`] to run it
/// without a consumer newtype.
///
/// # Examples
///
/// ```
/// use orion_transport_rest::request_extractor::RequiredCookie;
///
/// let headers = vec![(String::from("cookie"), String::from("session=tok"))];
/// assert_eq!(
///     RequiredCookie::new("session").extract(&headers),
///     Ok(String::from("tok"))
/// );
/// assert!(RequiredCookie::new("missing").extract(&headers).is_err());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequiredCookie {
    name: &'static str,
}

impl RequiredCookie {
    /// Creates an extractor for the named cookie.
    #[must_use]
    pub const fn new(name: &'static str) -> Self {
        Self { name }
    }

    /// Returns the cookie name.
    #[must_use] pub const fn name(&self) -> &'static str { self.name }

    /// Extracts the cookie value from the request headers.
    ///
    /// # Errors
    ///
    /// Returns [`RestError::BadRequest`] when the cookie is absent.
    pub fn extract(&self, headers: &[(String, String)]) -> Result<String, RestError> {
        cookie_value(headers, self.name)
            .map(String::from)
            .ok_or(RestError::BadRequest("missing required cookie"))
    }
}

/// JSON body validated against a declared schema before use.
///
/// Extraction parses the shared body as JSON and recursively applies
/// the schema's presence, constraint, and nested rules; violations
/// surface as `422` [`DomainError`]s carrying the failing path.
/// Wrap it in a consumer newtype to use it through [`RequestExtractor`],
/// mirroring the [`TransformedQueryParam`] pattern.
///
/// # Examples
///
/// ```
/// use orion_contracts::{
///     Constraint, FieldDescriptor, Presence, PrimitiveKind, ProjectionRole, SchemaDescriptor,
///     SchemaNode, Sensitivity, UnknownFieldsPolicy,
/// };
/// use orion_transport_rest::extract::SharedBody;
/// use orion_transport_rest::{HttpMethod, HttpRequest, SchemaValidatedBody};
///
/// static STR: SchemaNode = SchemaNode::Primitive(PrimitiveKind::Str);
/// static FIELDS: &[FieldDescriptor] = &[FieldDescriptor {
///     name: "name",
///     alias: None,
///     schema: &STR,
///     presence: Presence::Required,
///     sensitivity: Sensitivity::Normal,
///     constraints: &[Constraint::NonBlank],
///     default_value: None,
///     min_role: ProjectionRole::Public,
/// }];
/// static SCHEMA: SchemaDescriptor = SchemaDescriptor {
///     name: "Create",
///     unknown_fields: UnknownFieldsPolicy::Reject,
///     fields: FIELDS,
/// };
///
/// let request = HttpRequest::new(HttpMethod::Post, "/items", "", &[], br#"{"name":"amy"}"#, 0);
/// let body = SharedBody::from_request(&request);
/// let json = SchemaValidatedBody::new(&SCHEMA).extract(&body).expect("valid body");
/// assert!(orion_codec::to_json_string(&json).expect("render").contains("\"amy\""));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchemaValidatedBody {
    schema: &'static SchemaDescriptor,
}

impl SchemaValidatedBody {
    /// Creates a validator for `schema`.
    #[must_use]
    pub const fn new(schema: &'static SchemaDescriptor) -> Self {
        Self { schema }
    }

    /// Returns the bound schema.
    #[must_use] pub const fn schema(&self) -> &'static SchemaDescriptor { self.schema }

    /// Parses and validates the shared body.
    ///
    /// # Errors
    ///
    /// Returns a `422` [`DomainError`] when the body is not a JSON
    /// object or violates the schema.
    pub fn extract(&self, body: &SharedBody) -> Result<JsonValue, DomainError> {
        let text = body.json_text().map_err(|_err| {
            DomainError::new(
                ErrorKind::InvalidInput,
                "VALIDATION_BODY_JSON",
                "request body is not a JSON object",
            )
        })?;
        let json = parse_json(text).map_err(|_err| {
            DomainError::new(
                ErrorKind::InvalidInput,
                "VALIDATION_BODY_JSON",
                "request body is not valid JSON",
            )
        })?;
        validate_json(&json, self.schema)?;
        Ok(json)
    }
}

/// Decrypts a whole-body AEAD envelope captured in a [`SharedBody`].
///
/// Counterpart of the facade response-encryption interceptor, bound
/// to the request-direction AAD so response envelopes never open as
/// requests (and vice versa) under a shared key. Both envelope
/// versions are accepted: v1 and v2 are AEAD with version, key, and
/// nonce bound into the AAD, and key downgrade is separately
/// gateable through the cipher's minimum accepted key id; any
/// authenticity failure collapses to one `400` message.
#[cfg(feature = "crypto")]
#[derive(Debug, Clone)]
pub struct EncryptedBody {
    cipher: std::sync::Arc<orion_crypto::AeadCipher>,
    max_body_bytes: usize,
}

#[cfg(feature = "crypto")]
impl EncryptedBody {
    /// Creates a decryptor whose default envelope cap admits the
    /// crate's maximum plaintext body plus the v2 envelope overhead.
    #[must_use]
    pub fn new(cipher: std::sync::Arc<orion_crypto::AeadCipher>) -> Self {
        Self {
            cipher,
            max_body_bytes: crate::body_signature::DEFAULT_MAX_BODY_BYTES
                + orion_crypto::ENVELOPE_V2_OVERHEAD,
        }
    }

    /// Caps accepted envelopes at `max_body_bytes`.
    #[must_use]
    pub const fn with_max_body_bytes(mut self, max_body_bytes: usize) -> Self {
        self.max_body_bytes = max_body_bytes;
        self
    }

    /// Decrypts the captured body.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::sync::Arc;
    ///
    /// use orion_crypto::{AeadCipher, BODY_ENCRYPTION_REQUEST_AAD, SecretBytes};
    /// use orion_transport_rest::extract::SharedBody;
    /// use orion_transport_rest::{EncryptedBody, HttpMethod, HttpRequest};
    ///
    /// let cipher = Arc::new(AeadCipher::new(1, SecretBytes::new([9_u8; 32])));
    /// let envelope =
    ///     cipher.seal_v1(&[3_u8; 24], BODY_ENCRYPTION_REQUEST_AAD, b"hello body").expect("seals");
    /// let request = HttpRequest::new(HttpMethod::Post, "/items", "", &[], &envelope, 0);
    /// let body = SharedBody::from_request(&request);
    /// assert_eq!(EncryptedBody::new(cipher).extract(&body).expect("opens"), b"hello body");
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`RestError::PayloadLimitExceeded`] over the cap, or
    /// [`RestError::BadRequest`] when the envelope does not authenticate.
    pub fn extract(&self, body: &SharedBody) -> Result<Vec<u8>, RestError> {
        if body.raw_bytes().len() > self.max_body_bytes {
            return Err(RestError::PayloadLimitExceeded);
        }
        self.cipher
            .open(orion_crypto::BODY_ENCRYPTION_REQUEST_AAD, body.raw_bytes())
            .map_err(|_err| RestError::BadRequest("body decryption failed"))
    }
}
