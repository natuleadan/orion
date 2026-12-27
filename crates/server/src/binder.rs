//! Typed request binding: collect values from one request source into a
//! handler-owned type, with an optional map validator.

use std::collections::BTreeMap;
use std::sync::Arc;

use orion_contracts::{DomainError, ErrorKind, OperationOutput};
use orion_codec::JsonValue;

use crate::RestRequest;

/// Named custom binder: builds a value map from a request.
pub type NamedSourceFn = Arc<
    dyn for<'r> Fn(&'r RestRequest<'r>) -> Result<BTreeMap<String, String>, DomainError> + Send + Sync,
>;

/// Validator over a bound value map; `Err` carries the failure message.
pub type ValueMapValidatorFn = Arc<dyn Fn(&BTreeMap<String, String>) -> Result<(), String> + Send + Sync>;

/// Where a binding reads its values from.
///
/// Built-in sources are closed variants, so a mistyped source name fails
/// at compile time instead of at request time. Applications extend the
/// set with [`BindingSource::named`] for binders registered through
/// `register_named_source`; the name is only a registry key there, never
/// a selector parsed by the binder itself.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[expect(clippy::exhaustive_enums, reason = "closed built-in source set; extensions go through Named")]
pub enum BindingSource {
    /// Inbound headers map.
    Headers,
    /// `Cookie` header pairs.
    Cookies,
    /// Query string parameters.
    Query,
    /// Route path parameters.
    Path,
    /// Body interpreted by content type.
    Body,
    /// URL-encoded form fields.
    Form,
    /// Merged sources: path params, then body, query, headers, cookies;
    /// the earliest value wins.
    Combined,
    /// JSON body parsed into a typed value; reached through
    /// [`CallBinder::bind_json`], not through map binding.
    Json,
    /// Application-registered source, looked up by name.
    Named(String),
}

impl BindingSource {
    /// Builds a source addressed to a binder registered under `name`.
    #[must_use]
    pub fn named(name: impl Into<String>) -> Self {
        Self::Named(name.into())
    }

    /// Stable registry/diagnostic name of this source.
    #[must_use]
    pub const fn name(&self) -> &str {
        match self {
            Self::Headers => "headers",
            Self::Cookies => "cookies",
            Self::Query => "query",
            Self::Path => "path",
            Self::Body => "body",
            Self::Form => "form",
            Self::Combined => "combined",
            Self::Json => "json",
            Self::Named(name) => name.as_str(),
        }
    }
}

impl core::fmt::Display for BindingSource {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str(self.name())
    }
}

/// Binding failure with its source, optional field, and message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OriginFailure {
    /// Source name that was being read.
    pub origin: String,
    /// Key that failed, when known.
    pub key: Option<String>,
    /// Human-readable failure detail.
    pub detail: String,
}

impl OriginFailure {
    fn new(origin: &str, message: impl Into<String>) -> Self {
        Self { origin: String::from(origin), key: None, detail: message.into() }
    }

    fn with_field(origin: &str, key: impl Into<String>, message: impl Into<String>) -> Self {
        Self { origin: String::from(origin), key: Some(key.into()), detail: message.into() }
    }
}

impl core::fmt::Display for OriginFailure {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match &self.key {
            Some(key) => write!(formatter, "{} key {key}: {}", self.origin, self.detail),
            None => write!(formatter, "{}: {}", self.origin, self.detail),
        }
    }
}

impl core::error::Error for OriginFailure {}

impl From<OriginFailure> for DomainError {
    fn from(failure: OriginFailure) -> Self {
        DomainError::with_owned_message(ErrorKind::BadRequest, "BIND_FAILED", failure.to_string())
    }
}

/// Builds a typed value from a flat string map collected from one source.
pub trait ValueMapSource: Sized {
    /// # Errors
    ///
    /// Returns the failure message when the map cannot produce `Self`.
    fn from_map(map: &BTreeMap<String, String>) -> Result<Self, String>;
}

impl ValueMapSource for BTreeMap<String, String> {
    fn from_map(map: &BTreeMap<String, String>) -> Result<Self, String> {
        Ok(map.clone())
    }
}

/// Per-request binder created by [`RestRequest::binder`].
#[derive(Debug, Clone)]
pub struct CallBinder<'a> {
    request: &'a RestRequest<'a>,
    map_validation_disabled: bool,
}

impl<'a> CallBinder<'a> {
    /// Creates a binder over `request`.
    #[must_use]
    pub const fn new(request: &'a RestRequest<'a>) -> Self {
        Self { request, map_validation_disabled: false }
    }

    /// Skips the map validator for bindings made through the returned binder.
    #[must_use]
    pub const fn disable_map_validation(mut self) -> Self {
        self.map_validation_disabled = true;
        self
    }

    /// Re-enables the map validator (the default).
    #[must_use]
    pub const fn with_validation(mut self) -> Self {
        self.map_validation_disabled = false;
        self
    }

    fn finish<T>(&self, origin: &str, map: &BTreeMap<String, String>) -> Result<T, OriginFailure>
    where
        T: ValueMapSource,
    {
        if !self.map_validation_disabled
            && let Some(validator) = &self.request.bind_validator
            && let Err(message) = validator(map)
        {
            return Err(OriginFailure::new(origin, message));
        }
        T::from_map(map).map_err(|message| OriginFailure::new(origin, message))
    }

    fn map_source<T>(&self, origin: &str, map: &BTreeMap<String, String>) -> Result<T, OriginFailure>
    where
        T: ValueMapSource,
    {
        self.finish(origin, map)
    }

    /// Binds `T` from `source`.
    ///
    /// [`BindingSource::Named`] resolves through the binders registered
    /// under that name; every other variant reads its built-in map.
    ///
    /// # Errors
    ///
    /// Returns [`OriginFailure`] when validation or `T::from_map` fails,
    /// when no binder is registered under a named source, or when
    /// `source` is [`BindingSource::Json`] (that binds through
    /// [`Self::bind_json`]; produced-output headers bind through
    /// [`extract_response_values`]).
    pub fn bind_from<T>(&self, source: &BindingSource) -> Result<T, OriginFailure>
    where
        T: ValueMapSource,
    {
        let origin = source.name();
        match source {
            BindingSource::Headers => self.map_source(origin, &self.request.headers),
            BindingSource::Cookies => {
                let map = parse_cookie_pairs(self.request.header("cookie"));
                self.map_source(origin, &map)
            }
            BindingSource::Query => self.map_source(origin, &self.request.query),
            BindingSource::Path => self.map_source(origin, &self.request.params),
            BindingSource::Form => {
                let map = self.request.form_field_map();
                self.map_source(origin, &map)
            }
            BindingSource::Body => {
                let map = self.body_map()?;
                self.map_source(origin, &map)
            }
            BindingSource::Combined => {
                fn extend_first_wins(target: &mut BTreeMap<String, String>, source: BTreeMap<String, String>) {
                    for (key, value) in source {
                        if !value.is_empty() {
                            target.entry(key).or_insert(value);
                        }
                    }
                }
                let mut merged = BTreeMap::new();
                extend_first_wins(&mut merged, self.request.params.clone());
                if !self.request.body.is_empty()
                    && let Ok(body_map) = self.body_map()
                {
                    extend_first_wins(&mut merged, body_map);
                }
                extend_first_wins(&mut merged, self.request.query.clone());
                extend_first_wins(&mut merged, self.request.headers.clone());
                extend_first_wins(&mut merged, parse_cookie_pairs(self.request.header("cookie")));
                self.map_source(origin, &merged)
            }
            BindingSource::Json => Err(OriginFailure::new(origin, "json payload binds through bind_json")),
            BindingSource::Named(name) => {
                let binder = self.request.binders.get(name).ok_or_else(|| {
                    OriginFailure::with_field(origin, name, "no binder registered under this name")
                })?;
                let map = binder(self.request).map_err(|error| {
                    OriginFailure::with_field(origin, name, format!("{}: {}", error.code(), error.message()))
                })?;
                self.finish(origin, &map)
            }
        }
    }

    fn codec(&self) -> Option<std::sync::Arc<dyn orion_codec::JsonCodec>> {
        self.request
            .ctx
            .extension_state::<crate::state::DispatchExtensions>()
            .and_then(|extensions| extensions.json_codec.clone())
            .map(|handle| handle.0)
    }

    fn body_map(&self) -> Result<BTreeMap<String, String>, OriginFailure> {
        let content_type = self.request.content_type().unwrap_or("");
        if self.request.is_json() {
            return match parse_json_body(self.request.body, self.codec().as_deref()) {
                Ok(Some(value @ JsonValue::Object(_))) => Ok(flatten_json_object(&value)),
                Ok(Some(_)) => Err(OriginFailure::new(BindingSource::Body.name(), "expected a JSON object body")),
                Ok(None) => Ok(BTreeMap::new()),
                Err(message) => Err(OriginFailure::new(BindingSource::Body.name(), message)),
            };
        }
        if content_type.eq_ignore_ascii_case("application/cbor") {
            let value = orion_codec::decode_cbor(self.request.body)
                .map_err(|e| OriginFailure::new(BindingSource::Body.name(), format!("invalid cbor body: {e}")))?;
            return match value {
                JsonValue::Object(_) => Ok(flatten_json_object(&value)),
                _ => Err(OriginFailure::new(BindingSource::Body.name(), "expected a CBOR map body")),
            };
        }
        if content_type.eq_ignore_ascii_case("application/msgpack") || content_type.eq_ignore_ascii_case("application/vnd.msgpack") {
            let value = orion_codec::decode_msgpack(self.request.body)
                .map_err(|e| OriginFailure::new(BindingSource::Body.name(), format!("invalid msgpack body: {e}")))?;
            return match value {
                JsonValue::Object(_) => Ok(flatten_json_object(&value)),
                _ => Err(OriginFailure::new(BindingSource::Body.name(), "expected a MessagePack map body")),
            };
        }
        if content_type.eq_ignore_ascii_case("application/xml") || content_type.eq_ignore_ascii_case("text/xml") {
            let value = orion_codec::decode_xml(self.request.body)
                .map_err(|e| OriginFailure::new(BindingSource::Body.name(), format!("invalid xml body: {e}")))?;
            return flatten_xml_root_strict(&value);
        }
        if content_type.eq_ignore_ascii_case("multipart/form-data") {
            let form = self
                .request
                .parsed_multipart()
                .map_err(|e| OriginFailure::new(BindingSource::Body.name(), e.message().to_string()))?;
            return Ok(form
                .fields()
                .iter()
                .map(|part| (part.name.clone(), String::from_utf8_lossy(&part.bytes).into_owned()))
                .collect());
        }
        if content_type.is_empty() || content_type.eq_ignore_ascii_case("application/x-www-form-urlencoded") {
            if self.request.body.is_empty() {
                return Ok(BTreeMap::new());
            }
            let text = core::str::from_utf8(self.request.body)
                .map_err(|_e| OriginFailure::new(BindingSource::Body.name(), "unsupported body content type"))?;
            if content_type.is_empty() && !text.contains('=') {
                return Err(OriginFailure::new(BindingSource::Body.name(), "unsupported body content type"));
            }
            return orion_transport_rest::parse_form_urlencoded(text, orion_transport_rest::router::DuplicateParamPolicy::Collect)
                .map(|map| {
                    map.into_iter()
                        .filter_map(|(key, mut values)| values.drain(..).next().map(|value| (key, value)))
                        .collect()
                })
                .map_err(|_e| OriginFailure::new(BindingSource::Body.name(), "unsupported body content type"));
        }
        Err(OriginFailure::new(
            BindingSource::Body.name(),
            format!("unsupported body content type: {content_type}"),
        ))
    }

    /// Converts the incoming JSON payload into a typed value.
    ///
    /// # Errors
    ///
    /// Returns [`OriginFailure`] if JSON decoding fails or the resulting
    /// conversion fails.
    pub fn bind_json<T>(&self) -> Result<T, OriginFailure>
    where
        T: TryFrom<JsonValue>,
        T::Error: std::fmt::Display,
    {
        let value = parse_json_body(self.request.body, self.codec().as_deref()).map_err(|message| OriginFailure::new(BindingSource::Json.name(), message))?;
        let value = value.ok_or_else(|| OriginFailure::new(BindingSource::Json.name(), "request body is empty"))?;
        if !self.map_validation_disabled
            && let Some(validator) = &self.request.bind_validator
            && let JsonValue::Object(_) = &value
            && let Err(message) = validator(&flatten_json_object(&value))
        {
            return Err(OriginFailure::new(BindingSource::Json.name(), message));
        }
        T::try_from(value).map_err(|error| OriginFailure::new(BindingSource::Json.name(), error.to_string()))
    }

}

/// Binds `T` from a produced response's headers.
///
/// # Errors
///
/// Returns [`OriginFailure`] with source `response-headers` when
/// `T::from_map` fails.
pub fn extract_response_values<T>(output: &OperationOutput) -> Result<T, OriginFailure>
where
    T: ValueMapSource,
{
    T::from_map(&output.metadata).map_err(|message| OriginFailure::new(RESPONSE_HEADERS_NAME, message))
}

/// Diagnostic origin name for produced-output header binding.
const RESPONSE_HEADERS_NAME: &str = "response-headers";

fn parse_cookie_pairs(header: Option<&str>) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let Some(header) = header else {
        return map;
    };
    for pair in header.split(';') {
        let pair = pair.trim();
        if let Some((name, value)) = pair.split_once('=') {
            map.entry(String::from(name.trim())).or_insert_with(|| String::from(value.trim()));
        } else if !pair.is_empty() {
            map.entry(String::from(pair)).or_insert_with(String::new);
        }
    }
    map
}

fn parse_json_body(body: &[u8], codec: Option<&dyn orion_codec::JsonCodec>) -> Result<Option<JsonValue>, String> {
    if body.is_empty() {
        return Ok(None);
    }
    let text = core::str::from_utf8(body).map_err(|_e| String::from("request body is not utf-8"))?;
    match codec {
        Some(codec) => codec.decode(text).map(Some).map_err(|e| format!("request body is not valid JSON: {e}")),
        None => orion_codec::parse_json(text)
            .map(Some)
            .map_err(|e| format!("request body is not valid JSON: {e}")),
    }
}

fn flatten_json_object(value: &JsonValue) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    if let JsonValue::Object(entries) = value {
        for (key, entry) in entries {
            let rendered = match entry {
                JsonValue::String(text) => text.clone(),
                other => orion_codec::to_json_string(other).unwrap_or_default(),
            };
            map.insert(key.clone(), rendered);
        }
    }
    map
}

/// Flattens a decoded XML document: the single root element's object
/// entries become the map (scalars flatten to an empty map).
fn flatten_xml_root_strict(value: &JsonValue) -> Result<BTreeMap<String, String>, OriginFailure> {
    match value {
        JsonValue::Object(map) if map.len() == 1 => {
            let inner = map.values().next().unwrap_or(&JsonValue::Null);
            match inner {
                JsonValue::Object(_) => Ok(flatten_json_object(inner)),
                _ => Err(OriginFailure::new(BindingSource::Body.name(), "expected an XML element body")),
            }
        }
        JsonValue::Object(_) => Ok(flatten_json_object(value)),
        _ => Err(OriginFailure::new(BindingSource::Body.name(), "expected an XML element body")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binding_source_names_match_the_wire_registries() {
        let cases = [
            (BindingSource::Headers, "headers"),
            (BindingSource::Cookies, "cookies"),
            (BindingSource::Query, "query"),
            (BindingSource::Path, "path"),
            (BindingSource::Body, "body"),
            (BindingSource::Form, "form"),
            (BindingSource::Combined, "combined"),
            (BindingSource::Json, "json"),
        ];
        for (source, expected) in cases {
            assert_eq!(source.name(), expected, "name for {source:?}");
            assert_eq!(source.to_string(), expected, "display for {source:?}");
        }
    }

    #[test]
    fn named_source_stays_distinct_from_builtins() {
        let custom = BindingSource::named("headers");
        assert_eq!(custom, BindingSource::Named(String::from("headers")));
        assert_ne!(custom, BindingSource::Headers);
        assert_eq!(custom.name(), "headers");
    }
}
