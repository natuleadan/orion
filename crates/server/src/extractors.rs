//! Macro-free typed request parameter extractors.
//!
//! Handlers can compose built-in or consumer-defined [`CallExtractor`]
//! extractors directly or via tuple composition without procedural
//! macros or reflection. [`CallExtractor`] is the serving contract over
//! [`CallContext`], [`OperationCall`], and normalized headers; transport-level
//! parsers over a buffered wire request are a separate layer.

use std::collections::BTreeMap;

use orion_codec::json::{JsonValue, parse_json};
use orion_contracts::{AuthPrincipal, CallContext, DomainError, ErrorKind, OperationCall, TenantScope};

/// Extracts a typed parameter from call context, operation payload, and headers.
pub trait CallExtractor: Sized {
    /// Parses and validates `Self` from the incoming request parts.
    ///
    /// # Errors
    ///
    /// Returns a [`DomainError`] when required inputs are missing or invalid.
    fn extract_from_call(
        ctx: &CallContext,
        call: &OperationCall,
        headers: &BTreeMap<String, String>,
    ) -> Result<Self, DomainError>;
}

/// Invokes [`CallExtractor::extract_from_call`] for type `T`.
///
/// # Errors
///
/// Propagates any validation or missing-input error returned by `T`.
pub fn extract<T: CallExtractor>(
    ctx: &CallContext,
    call: &OperationCall,
    headers: &BTreeMap<String, String>,
) -> Result<T, DomainError> {
    T::extract_from_call(ctx, call, headers)
}

fn header_ci<'a>(
    call: &'a OperationCall,
    headers: &'a BTreeMap<String, String>,
    name: &str,
) -> Option<&'a str> {
    if let Some((_, val)) = headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
    {
        return Some(val.as_str());
    }
    let meta_key = format!("http.header.{}", name.to_ascii_lowercase());
    call.metadata.get(&meta_key).map(String::as_str)
}

/// Extracts inbound trace, query parameters, and HTTP headers into `OperationCall::metadata`.
#[cfg(feature = "resilience")]
pub(crate) fn populate_call_metadata(
    path: &str,
    headers: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut metadata = crate::server_span::ambient_trace_metadata(headers);
    if let Some((_, query)) = path.split_once('?') {
        for pair in query.split('&').filter(|part| !part.is_empty()) {
            let (raw_k, raw_v) = pair.split_once('=').unwrap_or((pair, ""));
            let key = raw_k.trim();
            if !key.is_empty()
                && !key.starts_with("http.header.")
                && key != "traceparent"
                && key != "tracestate"
            {
                metadata.entry(String::from(key)).or_insert_with(|| String::from(raw_v));
            }
        }
    }
    for (name, value) in headers {
        // Parsed header names arrive already lower-cased; only pay the
        // lowercase copy when a caller supplied mixed-case names.
        if name.bytes().all(|byte| !byte.is_ascii_uppercase()) {
            metadata.insert(format!("http.header.{name}"), value.clone());
        } else {
            metadata.insert(format!("http.header.{}", name.to_ascii_lowercase()), value.clone());
        }
    }
    metadata
}

/// RFC 6750 `token68` shape check (mirrors the auth crate's parser).
fn is_token68(value: &str) -> bool {
    let core = value.trim_end_matches('=');
    !core.is_empty()
        && core
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'+' | b'/'))
}

/// Extracts a non-empty `Authorization: Bearer <token>` credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BearerToken(pub String);

impl CallExtractor for BearerToken {
    fn extract_from_call(
        _ctx: &CallContext,
        call: &OperationCall,
        headers: &BTreeMap<String, String>,
    ) -> Result<Self, DomainError> {
        let raw = header_ci(call, headers, "authorization").ok_or_else(|| {
            DomainError::new(
                ErrorKind::Unauthorized,
                "EXTRACTOR_MISSING_BEARER",
                "missing Authorization header",
            )
        })?;
        let (scheme, token) = raw.trim().split_once(' ').ok_or_else(|| {
            DomainError::new(
                ErrorKind::Unauthorized,
                "EXTRACTOR_INVALID_BEARER",
                "expected Bearer token scheme",
            )
        })?;
        if !scheme.eq_ignore_ascii_case("bearer") || token.is_empty() || !is_token68(token) {
            return Err(DomainError::new(
                ErrorKind::Unauthorized,
                "EXTRACTOR_INVALID_BEARER",
                "expected a single-space Bearer token68 credential",
            ));
        }
        Ok(Self(String::from(token)))
    }
}

/// Extracts the active [`TenantScope`] from [`CallContext`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TenantExtractor(pub TenantScope);

impl CallExtractor for TenantExtractor {
    fn extract_from_call(
        ctx: &CallContext,
        _call: &OperationCall,
        _headers: &BTreeMap<String, String>,
    ) -> Result<Self, DomainError> {
        Ok(Self(ctx.tenant()))
    }
}

/// Extracts the typed [`AuthPrincipal`] attached to [`CallContext`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrincipalExtractor(pub AuthPrincipal);

impl CallExtractor for PrincipalExtractor {
    fn extract_from_call(
        ctx: &CallContext,
        _call: &OperationCall,
        _headers: &BTreeMap<String, String>,
    ) -> Result<Self, DomainError> {
        ctx.principal().cloned().map(Self).ok_or_else(|| {
            DomainError::new(
                ErrorKind::Unauthorized,
                "EXTRACTOR_MISSING_PRINCIPAL",
                "authenticated principal is not present in call context",
            )
        })
    }
}

/// Extracts and parses the operation payload as JSON.
#[derive(Debug, Clone, PartialEq)]
pub struct JsonPayload(pub JsonValue);

impl CallExtractor for JsonPayload {
    fn extract_from_call(
        ctx: &CallContext,
        call: &OperationCall,
        _headers: &BTreeMap<String, String>,
    ) -> Result<Self, DomainError> {
        let text = core::str::from_utf8(&call.payload).map_err(|_err| {
            DomainError::new(
                ErrorKind::InvalidInput,
                "EXTRACTOR_INVALID_UTF8",
                "request payload must be valid UTF-8 JSON",
            )
        })?;
        let parsed = match ctx
            .extension_state::<crate::state::DispatchExtensions>()
            .and_then(|extensions| extensions.json_codec.clone())
        {
            Some(codec) => codec.decode(text).map_err(|e| {
                DomainError::with_owned_message(ErrorKind::InvalidInput, "EXTRACTOR_INVALID_JSON", format!("request payload is not valid JSON: {e}"))
            })?,
            None => parse_json(text).map_err(|_err| {
                DomainError::new(
                    ErrorKind::InvalidInput,
                    "EXTRACTOR_INVALID_JSON",
                    "request payload is not valid JSON",
                )
            })?,
        };
        Ok(Self(parsed))
    }
}

/// Extracts bounded pagination parameters (`limit` capped at `100`, `offset`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageParams {
    /// Requested page size (`1..=100`, defaults to `20`).
    pub limit: u32,
    /// Zero-based item offset (defaults to `0`).
    pub offset: u32,
}

impl PageParams {
    /// Maximum allowed page size.
    pub const MAX_LIMIT: u32 = 100;
    /// Default page size when `limit` is omitted.
    pub const DEFAULT_LIMIT: u32 = 20;
}

impl PageParams {
    /// Extracts pagination parameters under caller-chosen bounds.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when `limit` or `offset` is malformed or out of range.
    pub fn extract_with_limits(call: &OperationCall, max_limit: u32, default_limit: u32) -> Result<Self, DomainError> {
        let limit = match call.metadata.get("limit") {
            Some(raw) => {
                let parsed = raw.trim().parse::<u32>().map_err(|_err| {
                    DomainError::new(
                        ErrorKind::InvalidInput,
                        "EXTRACTOR_INVALID_LIMIT",
                        "limit must be a positive integer",
                    )
                })?;
                if parsed == 0 || parsed > max_limit {
                    return Err(DomainError::new(
                        ErrorKind::InvalidInput,
                        "EXTRACTOR_LIMIT_OUT_OF_RANGE",
                        "limit must be a positive integer within the configured maximum",
                    ));
                }
                parsed
            }
            None => default_limit,
        };
        let offset = match call.metadata.get("offset") {
            Some(raw) => raw.trim().parse::<u32>().map_err(|_err| DomainError::new(ErrorKind::InvalidInput, "EXTRACTOR_INVALID_OFFSET", "offset must be a non-negative integer"))?,
            None => 0,
        };
        Ok(Self { limit, offset })
    }
}

impl CallExtractor for PageParams {
    fn extract_from_call(
        ctx: &CallContext,
        call: &OperationCall,
        headers: &BTreeMap<String, String>,
    ) -> Result<Self, DomainError> {
        let _ = (ctx, headers);
        Self::extract_with_limits(call, Self::MAX_LIMIT, Self::DEFAULT_LIMIT)
    }
}

impl<A: CallExtractor, B: CallExtractor> CallExtractor for (A, B) {
    fn extract_from_call(
        ctx: &CallContext,
        call: &OperationCall,
        headers: &BTreeMap<String, String>,
    ) -> Result<Self, DomainError> {
        Ok((
            A::extract_from_call(ctx, call, headers)?,
            B::extract_from_call(ctx, call, headers)?,
        ))
    }
}

impl<A: CallExtractor, B: CallExtractor, C: CallExtractor> CallExtractor for (A, B, C) {
    fn extract_from_call(
        ctx: &CallContext,
        call: &OperationCall,
        headers: &BTreeMap<String, String>,
    ) -> Result<Self, DomainError> {
        Ok((
            A::extract_from_call(ctx, call, headers)?,
            B::extract_from_call(ctx, call, headers)?,
            C::extract_from_call(ctx, call, headers)?,
        ))
    }
}

#[cfg(feature = "rest")]
/// Extraction closure over a REST request.
pub type ExtractorFn = std::sync::Arc<dyn Fn(&crate::RestRequest<'_>) -> Option<String> + Send + Sync>;

/// One named value source usable as middleware/handler configuration:
/// an Authorization scheme, a header, a cookie, a query or path
/// parameter, a form field, or a custom closure over the request.
#[cfg(feature = "rest")]
pub struct SourceExtractor {
    name: String,
    key: String,
    scheme: Option<String>,
    extract: ExtractorFn,
}

#[cfg(feature = "rest")]
impl core::fmt::Debug for SourceExtractor {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("SourceExtractor")
            .field("name", &self.name)
            .field("key", &self.key)
            .field("scheme", &self.scheme)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "rest")]
impl SourceExtractor {
    /// Extracts header `name` (case-insensitive).
    #[must_use]
    pub fn header_source(name: impl Into<String>) -> Self {
        let key = name.into();
        let lookup = key.clone();
        Self {
            name: format!("header:{key}"),
            key,
            scheme: None,
            extract: std::sync::Arc::new(move |request| request.header(&lookup).map(String::from)),
        }
    }

    /// Extracts cookie `name`.
    #[must_use]
    pub fn cookie_source(name: impl Into<String>) -> Self {
        let key = name.into();
        let lookup = key.clone();
        Self {
            name: format!("cookie:{key}"),
            key,
            scheme: None,
            extract: std::sync::Arc::new(move |request| request.cookie(&lookup).map(String::from)),
        }
    }

    /// Extracts query parameter `name`.
    #[must_use]
    pub fn query_source(name: impl Into<String>) -> Self {
        let key = name.into();
        let lookup = key.clone();
        Self {
            name: format!("query:{key}"),
            key,
            scheme: None,
            extract: std::sync::Arc::new(move |request| request.query_param(&lookup).map(String::from)),
        }
    }

    /// Extracts path parameter `name`.
    #[must_use]
    pub fn param_source(name: impl Into<String>) -> Self {
        let key = name.into();
        let lookup = key.clone();
        Self {
            name: format!("param:{key}"),
            key,
            scheme: None,
            extract: std::sync::Arc::new(move |request| request.param(&lookup).map(String::from)),
        }
    }

    /// Extracts URL-encoded form field `name`.
    #[must_use]
    pub fn form_source(name: impl Into<String>) -> Self {
        let key = name.into();
        let lookup = key.clone();
        Self {
            name: format!("form:{key}"),
            key,
            scheme: None,
            extract: std::sync::Arc::new(move |request| request.form_field(&lookup)),
        }
    }

    /// Extracts a strict `Authorization: <scheme> <token68>` credential.
    #[must_use]
    pub fn authorization_source(scheme: impl Into<String>) -> Self {
        let scheme = scheme.into();
        let expected = scheme.clone();
        Self {
            name: format!("authorization:{scheme}"),
            key: String::from("authorization"),
            scheme: Some(scheme),
            extract: std::sync::Arc::new(move |request| {
                let raw = request.header("authorization")?;
                if expected.is_empty() {
                    let whole = raw.trim();
                    return (!whole.is_empty() && is_token68(whole)).then(|| String::from(whole));
                }
                let (actual, rest) = raw.trim().split_once(' ')?;
                if !actual.eq_ignore_ascii_case(&expected) || rest.starts_with(' ') || !is_token68(rest) {
                    return None;
                }
                Some(String::from(rest))
            }),
        }
    }

    /// Builds an extractor from a custom closure.
    #[must_use]
    pub fn new_custom(
        name: impl Into<String>,
        extract: impl Fn(&crate::RestRequest<'_>) -> Option<String> + Send + Sync + 'static,
    ) -> Self {
        Self { name: name.into(), key: String::new(), scheme: None, extract: std::sync::Arc::new(extract) }
    }

    /// Returns the extractor name (`kind:key` for built-ins).
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the source key (header/cookie/parameter/field name, or the
    /// scheme's header name for authorization extractors).
    #[must_use]
    pub fn key(&self) -> &str {
        &self.key
    }

    /// Returns the expected authorization scheme, when applicable.
    #[must_use]
    pub fn scheme(&self) -> Option<&str> {
        self.scheme.as_deref()
    }

    /// Returns `true` when `needle` appears (case-insensitively) in the
    /// extractor name, key, or scheme.
    #[must_use]
    pub fn matches_name(&self, needle: &str) -> bool {
        self.name.to_ascii_lowercase().contains(&needle.to_ascii_lowercase())
            || self.key.to_ascii_lowercase().contains(&needle.to_ascii_lowercase())
            || self.scheme.as_deref().is_some_and(|scheme| scheme.to_ascii_lowercase().contains(&needle.to_ascii_lowercase()))
    }

    /// Runs this extractor over `request`.
    #[must_use]
    pub fn extract(&self, request: &crate::RestRequest<'_>) -> Option<String> {
        (self.extract)(request)
    }
}

/// Resolves the first extractor in `extractors` that yields a value.
///
/// # Errors
///
/// Returns `EXTRACTOR_CHAIN_CYCLE` when two extractors share a name, or
/// `EXTRACTOR_NOT_FOUND` when none yields a value.
#[cfg(feature = "rest")]
pub fn resolve_source_chain(
    extractors: &[SourceExtractor],
    request: &crate::RestRequest<'_>,
) -> Result<String, DomainError> {
    let mut seen: Vec<String> = Vec::with_capacity(extractors.len());
    for extractor in extractors {
        let lowered = extractor.name.to_ascii_lowercase();
        if seen.contains(&lowered) {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "EXTRACTOR_CHAIN_CYCLE",
                "extractor chain contains duplicate names",
            ));
        }
        seen.push(lowered);
    }
    for extractor in extractors {
        if let Some(value) = extractor.extract(request)
            && !value.trim().is_empty()
        {
            return Ok(value);
        }
    }
    Err(DomainError::new(
        ErrorKind::NotFound,
        "EXTRACTOR_NOT_FOUND",
        "no extractor in the chain yielded a value",
    ))
}
