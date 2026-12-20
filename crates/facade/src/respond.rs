//! Validated response constructors for handlers returning
//! [`OperationOutput`].

#[path = "respond_cookie_attrs.rs"]
mod cookie_attrs_impl;
pub use cookie_attrs_impl::{CookieAttrs, CookieSameSite, FileDisposition, FileServeOptions};
#[cfg(feature = "rest")]
pub use cookie_attrs_impl::serve_file_with;
use std::collections::BTreeMap;

use orion_contracts::{DomainError, ErrorKind, OperationOutput};

/// JSON value type used by [`json`].
pub use orion_codec::JsonValue;

fn output(status: u16, payload: Vec<u8>, metadata: BTreeMap<String, String>) -> OperationOutput {
    OperationOutput {
        status,
        payload,
        metadata,
    }
}

fn content_type_only(value: &str) -> BTreeMap<String, String> {
    let mut metadata = BTreeMap::new();
    metadata.insert(String::from("content-type"), String::from(value));
    metadata
}

/// Builds a JSON response with `content-type: application/json`.
///
/// # Errors
///
/// Returns [`ErrorKind::Internal`] when the value cannot be serialized
/// (for example a non-finite float).
///
/// # Examples
///
/// ```
/// let out = orion_facade::respond::json(200, &orion_facade::respond::JsonValue::Integer(42))
///     .expect("finite integer serializes");
/// assert_eq!(out.payload, b"42");
/// ```
pub fn json(status: u16, value: &JsonValue) -> Result<OperationOutput, DomainError> {
    let encoded = orion_codec::to_json_string(value).map_err(|_e| {
        DomainError::new(ErrorKind::Internal, "SERIALIZATION_FAILED", "json serialization failed")
    })?;
    Ok(output(status, encoded.into_bytes(), content_type_only("application/json")))
}

/// Builds a plain-text response with `content-type: text/plain; charset=utf-8`.
///
/// # Examples
///
/// ```
/// let out = orion_facade::respond::text(200, "ok");
/// assert_eq!(out.payload, b"ok");
/// ```
pub fn text(status: u16, value: &str) -> OperationOutput {
    output(
        status,
        value.as_bytes().to_vec(),
        content_type_only("text/plain; charset=utf-8"),
    )
}

/// Builds a response with an empty payload and no `content-type`.
///
/// # Examples
///
/// ```
/// let out = orion_facade::respond::empty(204);
/// assert!(out.payload.is_empty());
/// ```
pub fn empty(status: u16) -> OperationOutput {
    output(status, Vec::new(), BTreeMap::new())
}

/// Builds a redirect response after validating the target with the same
/// rules the declarative redirect table enforces.
///
/// # Errors
///
/// Returns [`ErrorKind::InvalidInput`] when the target is unsafe (control
/// characters, userinfo or fragment markers, or an unsafe query).
///
/// # Examples
///
/// ```
/// use orion_transport_rest::redirect::RedirectStatus;
/// let out = orion_facade::respond::redirect(RedirectStatus::Found, "/next")
///     .expect("local target is safe");
/// assert_eq!(out.status, 302);
/// ```
#[cfg(feature = "rest")]
pub fn redirect(
    status: orion_transport_rest::redirect::RedirectStatus,
    target: &str,
) -> Result<OperationOutput, DomainError> {
    orion_transport_rest::redirect::validate_redirect_target(target).map_err(|err| {
        let message = match err {
            orion_transport_rest::RestError::BadRequest(message) => message,
            _ => "unsafe redirect target",
        };
        DomainError::new(ErrorKind::InvalidInput, "INVALID_REDIRECT_TARGET", message)
    })?;
    let mut metadata = BTreeMap::new();
    metadata.insert(String::from("location"), String::from(target));
    metadata.insert(String::from("cache-control"), String::from("no-store"));
    Ok(output(status.code(), Vec::new(), metadata))
}

/// Builds an attachment download response with a sniffed `content-type`
/// and a sanitized `content-disposition` for `filename`.
///
/// # Examples
///
/// ```
/// let out = orion_facade::respond::download("report.txt", b"%PDF-1.7 demo".to_vec());
/// assert_eq!(out.status, 200);
/// ```
#[cfg(feature = "rest")]
pub fn download(filename: &str, bytes: Vec<u8>) -> OperationOutput {
    let mut metadata = BTreeMap::new();
    metadata.insert(
        String::from("content-type"),
        String::from(orion_transport_rest::multipart::detect_mime_from_bytes(&bytes)),
    );
    for (name, value) in orion_transport_rest::assets::safe_download_headers(filename) {
        metadata.insert(String::from(name), value);
    }
    output(200, bytes, metadata)
}

/// Percent-encodes one cookie value component (unreserved bytes pass through).
fn encode_cookie_component(value: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0xF)]));
        }
    }
    out
}

/// Percent-decodes one cookie value component produced by [`Reply::flash`]
/// and [`Reply::with_input`]; malformed escapes pass through unchanged.
pub(crate) fn decode_cookie_component(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0_usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = |b: u8| -> Option<u8> {
                match b {
                    b'0'..=b'9' => Some(b - b'0'),
                    b'a'..=b'f' => Some(b - b'a' + 10),
                    b'A'..=b'F' => Some(b - b'A' + 10),
                    _ => None,
                }
            };
            if let (Some(hi), Some(lo)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                out.push(hi * 16 + lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Chainable response builder carrying status, headers, and payload.
///
/// Starts at `200` and no payload; each setter returns the builder for
/// chaining and [`Reply::build`] freezes the [`OperationOutput`].
///
/// # Examples
///
/// ```
/// let out = orion_facade::respond::Reply::status(201)
///     .header("x-made", "yes")
///     .text("created")
///     .build();
/// assert_eq!(out.status, 201);
/// assert_eq!(out.metadata.get("x-made").map(String::as_str), Some("yes"));
/// ```
#[derive(Debug, Clone, Default)]
pub struct Reply {
    status: u16,
    metadata: BTreeMap<String, String>,
    payload: Vec<u8>,
}

impl Reply {
    /// Starts an empty reply with the given status.
    #[must_use]
    pub const fn status(status: u16) -> Self {
        Self { status, metadata: BTreeMap::new(), payload: Vec::new() }
    }

    fn set_ci(&mut self, name: &str, value: String) {
        self.metadata.retain(|key, _| !key.eq_ignore_ascii_case(name));
        self.metadata.insert(String::from(name), value);
    }

    fn append_cookie(&mut self, cookie: String) {
        match self.metadata.iter_mut().find(|(key, _)| key.eq_ignore_ascii_case("set-cookie")) {
            Some((_, existing)) => {
                existing.push('\n');
                existing.push_str(&cookie);
            }
            None => {
                self.metadata.insert(String::from("set-cookie"), cookie);
            }
        }
    }

    /// Sets (replacing case-insensitively) one response header. A
    /// `set-cookie` value appends to any cookie already queued.
    #[must_use]
    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        let name = name.into();
        let value = value.into();
        if name.eq_ignore_ascii_case("set-cookie") {
            self.append_cookie(value);
        } else {
            self.set_ci(&name, value);
        }
        self
    }

    /// Appends one header value instead of replacing it. A
    /// `set-cookie` value queues another cookie; any other header
    /// joins the existing value with `, ` (the wire combination
    /// rule for repeated headers).
    #[must_use]
    pub fn append_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        let name = name.into();
        let value = value.into();
        if name.eq_ignore_ascii_case("set-cookie") {
            self.append_cookie(value);
        } else {
            match self.metadata.iter_mut().find(|(key, _)| key.eq_ignore_ascii_case(&name)) {
                Some((_, existing)) => {
                    existing.push_str(", ");
                    existing.push_str(&value);
                }
                None => {
                    self.metadata.insert(name, value);
                }
            }
        }
        self
    }

    /// Overrides the status after construction (chainable counterpart
    /// of the [`Reply::status`] constructor).
    #[must_use]
    pub const fn with_status(mut self, status: u16) -> Self {
        self.status = status;
        self
    }

    /// Returns the current value of a queued header, when set.
    #[must_use]
    pub fn response_header(&self, name: &str) -> Option<&str> {
        self.metadata
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    /// Sets the `content-type` header.
    #[must_use]
    pub fn content_type(self, value: &str) -> Self {
        self.header("content-type", value)
    }

    /// Adds one `vary` token, appending to any existing value.
    #[must_use]
    pub fn vary(mut self, value: &str) -> Self {
        match self.metadata.iter_mut().find(|(key, _)| key.eq_ignore_ascii_case("vary")) {
            Some((_, existing)) if existing.split(',').any(|token| token.trim().eq_ignore_ascii_case(value)) => {}
            Some((_, existing)) => {
                existing.push_str(", ");
                existing.push_str(value);
            }
            None => {
                self.metadata.insert(String::from("vary"), String::from(value));
            }
        }
        self
    }

    /// Serializes `value` as JSON and sets the JSON content type.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Internal`] when the value cannot be serialized.
    pub fn json(mut self, value: &JsonValue) -> Result<Self, DomainError> {
        let encoded = orion_codec::to_json_string(value).map_err(|_e| {
            DomainError::new(ErrorKind::Internal, "RESPONSE_JSON_ENCODE", "value is not JSON-serializable")
        })?;
        self.payload = encoded.into_bytes();
        self.set_ci("content-type", String::from("application/json"));
        Ok(self)
    }

    /// Sets a plain-text payload.
    #[must_use]
    pub fn text(mut self, value: &str) -> Self {
        self.payload = value.as_bytes().to_vec();
        if !self.metadata.keys().any(|key| key.eq_ignore_ascii_case("content-type")) {
            self.metadata.insert(String::from("content-type"), String::from("text/plain; charset=utf-8"));
        }
        self
    }

    /// Sets raw payload bytes without touching headers.
    #[must_use]
    pub fn bytes(mut self, bytes: Vec<u8>) -> Self {
        self.payload = bytes;
        self
    }

    /// Sets raw payload bytes and marks the response untransformable.
    #[must_use]
    pub fn stream(mut self, bytes: Vec<u8>) -> Self {
        self.payload = bytes;
        if !self.metadata.keys().any(|key| key.eq_ignore_ascii_case("cache-control")) {
            self.set_ci("cache-control", String::from("no-transform"));
        }
        self
    }

    /// Queues a one-shot flash cookie read back via `RestRequest::flash_value`.
    #[must_use]
    pub fn flash(mut self, key: &str, value: &str) -> Self {
        let safe_key = sanitize_flash_key(key);
        self.append_cookie(format!(
            "flash_{safe_key}={}; Path=/; HttpOnly; SameSite=Lax; Max-Age=300",
            encode_cookie_component(value)
        ));
        self
    }

    /// Queues the given form input as an `old_input` cookie readable via
    /// `RestRequest::old_input`.
    #[must_use]
    pub fn with_input(mut self, input: &BTreeMap<String, String>) -> Self {
        // Keep the cookie within conservative browser limits: stop adding
        // pairs once the encoded payload would exceed ~3 KiB.
        let mut encoded = String::new();
        for (k, v) in input {
            let pair = format!("{}={}", encode_cookie_component(k), encode_cookie_component(v));
            if encoded.len() + 1 + pair.len() > 3072 {
                break;
            }
            if !encoded.is_empty() {
                encoded.push('&');
            }
            encoded.push_str(&pair);
        }
        if encoded.is_empty() {
            return self;
        }
        self.append_cookie(format!("old_input={encoded}; Path=/; HttpOnly; SameSite=Lax; Max-Age=300"));
        self
    }

    /// Converts this builder into a redirect to `target`. The status
    /// becomes `303` unless a `3xx` status was set explicitly via
    /// [`Reply::status`]; any payload is cleared. The target is validated
    /// with the same rules as [`redirect`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] for unsafe targets.
    #[cfg(feature = "rest")]
    pub fn redirect_to(mut self, target: &str) -> Result<Self, DomainError> {
        let validated = redirect(orion_transport_rest::redirect::RedirectStatus::SeeOther, target)?;
        if !(300..400).contains(&self.status) {
            self.status = validated.status;
        }
        self.payload.clear();
        self.metadata.retain(|key, _| !key.eq_ignore_ascii_case("content-type"));
        for (name, value) in validated.metadata {
            self.set_ci(&name, value);
        }
        Ok(self)
    }

    /// Freezes the builder into an [`OperationOutput`].
    #[must_use]
    pub fn build(self) -> OperationOutput {
        output(if self.status == 0 { 200 } else { self.status }, self.payload, self.metadata)
    }
}

/// Reads a regular file into an attachment response (status `200`).
/// The caller is responsible for confining `path` (see [`send_file_in`]
/// for a root-confined variant); the file is read fully into memory.
///
/// # Errors
///
/// Returns [`ErrorKind::Internal`] when the file cannot be read.
#[cfg(feature = "rest")]
pub fn send_file(path: &std::path::Path) -> Result<OperationOutput, DomainError> {
    let bytes = std::fs::read(path).map_err(|_e| {
        DomainError::with_owned_message(ErrorKind::Internal, "SEND_FILE_READ", format!("cannot read file: {}", path.display()))
    })?;
    let filename = path
        .file_name()
        .map_or_else(|| String::from("download"), |name| name.to_string_lossy().into_owned());
    Ok(download(&filename, bytes))
}

impl Reply {
    /// Serializes `value` as CBOR and sets the CBOR content type.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Internal`] when the value cannot be encoded.
    pub fn cbor(mut self, value: &JsonValue) -> Result<Self, DomainError> {
        self.payload = orion_codec::encode_cbor(value).map_err(|e| {
            DomainError::with_owned_message(ErrorKind::Internal, "RESPONSE_CBOR_ENCODE", format!("value is not cbor-encodable: {e}"))
        })?;
        self.set_ci("content-type", String::from("application/cbor"));
        Ok(self)
    }

    /// Serializes `value` as `MessagePack` and sets its content type.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Internal`] when the value cannot be encoded.
    pub fn msgpack(mut self, value: &JsonValue) -> Result<Self, DomainError> {
        self.payload = orion_codec::encode_msgpack(value).map_err(|e| {
            DomainError::with_owned_message(ErrorKind::Internal, "RESPONSE_MSGPACK_ENCODE", format!("value is not msgpack-encodable: {e}"))
        })?;
        self.set_ci("content-type", String::from("application/msgpack"));
        Ok(self)
    }

    /// Serializes `value` as XML and sets the XML content type.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Internal`] when the value cannot be encoded.
    pub fn xml(mut self, value: &JsonValue) -> Result<Self, DomainError> {
        let text = orion_codec::encode_xml(value).map_err(|e| {
            DomainError::with_owned_message(ErrorKind::Internal, "RESPONSE_XML_ENCODE", format!("value is not xml-encodable: {e}"))
        })?;
        self.payload = text.into_bytes();
        self.set_ci("content-type", String::from("application/xml; charset=utf-8"));
        Ok(self)
    }
}

/// Sanitizes a flash cookie key to `[A-Za-z0-9_-]` (shared with readers).
pub(crate) fn sanitize_flash_key(key: &str) -> String {
    let safe: String = key.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-')).collect();
    if safe.is_empty() {
        String::from("message")
    } else {
        safe
    }
}

/// Reads a file confined under `root` (canonicalized) into an attachment
/// response; escapes outside the root are rejected.
///
/// # Errors
///
/// Returns [`ErrorKind::Internal`] when the confined path cannot be read
/// and [`ErrorKind::InvalidInput`] when it escapes `root`.
#[cfg(feature = "rest")]
pub fn send_file_in(root: &std::path::Path, relative: &std::path::Path) -> Result<OperationOutput, DomainError> {
    let root_canon = root.canonicalize().map_err(|e| {
        DomainError::with_owned_message(ErrorKind::Internal, "SEND_FILE_READ", format!("cannot canonicalize root: {e}"))
    })?;
    let joined = root_canon.join(relative);
    let canon = joined.canonicalize().map_err(|_e| {
        DomainError::with_owned_message(ErrorKind::Internal, "SEND_FILE_READ", format!("cannot read file: {}", joined.display()))
    })?;
    if !canon.starts_with(&root_canon) {
        return Err(DomainError::new(ErrorKind::InvalidInput, "SEND_FILE_ESCAPE", "file path escapes the configured root"));
    }
    send_file(&canon)
}
