//! Validated response constructors for handlers returning
//! [`OperationOutput`].

#[path = "respond_cookie_attrs.rs"]
mod cookie_attrs_impl;
#[path = "respond/file_response.rs"]
mod file_response_impl;
#[cfg(feature = "rest")]
pub use file_response_impl::{FileResponse, file_response, send_file, send_file_in};
pub use cookie_attrs_impl::{CookieAttrs, CookieSameSite, FileDisposition, FileServeOptions};
#[cfg(feature = "rest")]
pub use cookie_attrs_impl::serve_file_with;
use std::collections::BTreeMap;

use orion_contracts::{DomainError, ErrorKind, OperationOutput};

/// JSON value type used by [`json`].
pub use orion_codec::JsonValue;

fn output(status: u16, payload: Vec<u8>, metadata: BTreeMap<String, String>) -> OperationOutput {
    OperationOutput { status, payload, metadata }
}

fn content_type_only(value: &str) -> BTreeMap<String, String> {
    let mut metadata = BTreeMap::new(); metadata.insert(String::from("content-type"), String::from(value)); metadata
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
/// let out = orion_server::respond::json(200, &orion_server::respond::JsonValue::Integer(42))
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
/// let out = orion_server::respond::text(200, "ok");
/// assert_eq!(out.payload, b"ok");
/// ```
pub fn text(status: u16, value: &str) -> OperationOutput {
    output(status, value.as_bytes().to_vec(), content_type_only("text/plain; charset=utf-8"))
}

/// Builds a response with an empty payload and no `content-type`.
///
/// # Examples
///
/// ```
/// let out = orion_server::respond::empty(204);
/// assert!(out.payload.is_empty());
/// ```
pub fn empty(status: u16) -> OperationOutput {
    output(status, Vec::new(), BTreeMap::new())
}

/// Internal metadata keys marking socket-level connection actions consumed by the HTTP finish path.
pub(crate) const SILENT_CLOSE_KEY: &str = "x-orion-silent-close";
/// See [`SILENT_CLOSE_KEY`].
pub(crate) const SEND_AND_CLOSE_KEY: &str = "x-orion-send-and-close";
/// Internal metadata carrying per-route early hints from pipeline to finish.
pub(crate) const EARLY_HINTS_KEY: &str = "x-orion-early-hints";

/// Attaches a route policy's early hints to a successful output
/// for the finish stage to emit (and strip) as a `103` response.
pub(crate) fn attach_early_hints(output: &mut OperationOutput, policy: &crate::route_policies::RoutePolicy) {
    if policy.early_hints.is_empty() {
        return;
    }
    let hints: Vec<String> = policy.early_hints.iter().filter(|hint| !hint.is_empty() && !hint.bytes().any(|byte| byte < 0x20 || byte == 0x7f)).cloned().collect();
    if !hints.is_empty() {
        output.metadata.insert(String::from(EARLY_HINTS_KEY), hints.join("\n"));
    }
}

/// Builds an output asking the socket path to terminate the connection without sending any response.
#[must_use]
pub fn silent_close() -> OperationOutput {
    output(499, Vec::new(), BTreeMap::from([(String::from(SILENT_CLOSE_KEY), String::from("1"))]))
}

/// Marks `output` so the socket path sends it, then closes the connection regardless of keep-alive.
#[must_use]
pub fn send_and_close(mut output_value: OperationOutput) -> OperationOutput {
    output_value.metadata.insert(String::from(SEND_AND_CLOSE_KEY), String::from("1"));
    output_value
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
/// let out = orion_server::respond::redirect(RedirectStatus::TemporaryRedirect, "/next")
///     .expect("local target is safe");
/// assert_eq!(out.status, 307);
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
    let mut metadata = BTreeMap::new(); metadata.insert(String::from("location"), String::from(target)); metadata.insert(String::from("cache-control"), String::from("no-store"));
    Ok(output(status.code(), Vec::new(), metadata))
}

/// Builds an attachment download response with a sniffed `content-type`
/// and a sanitized `content-disposition` for `filename`.
///
/// # Examples
///
/// ```
/// let out = orion_server::respond::attachment_response("report.txt", b"%PDF-1.7 demo".to_vec());
/// assert_eq!(out.status, 200);
/// ```
#[cfg(feature = "rest")]
pub fn attachment_response(filename: &str, bytes: Vec<u8>) -> OperationOutput {
    FileResponse::bytes(bytes)
        .download_name(filename)
        .build()
        .unwrap_or_else(|_error| output(500, Vec::new(), BTreeMap::new()))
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

/// Wire format a [`Reply`] encodes a JSON value into.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReplyFormat {
    /// JSON with `application/json`.
    Json,
    /// CBOR with `application/cbor`.
    Cbor,
    /// `MessagePack` with `application/msgpack`.
    MsgPack,
    /// XML with `application/xml; charset=utf-8`.
    Xml,
}

/// Chainable response builder carrying status, headers, and payload.
///
/// Starts at `200` and no payload; each setter returns the builder for
/// chaining and [`Reply::build`] freezes the [`OperationOutput`].
///
/// # Examples
///
/// ```
/// let out = orion_server::respond::Reply::status(201)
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
    queued_flash_items: Vec<(String, String)>,
    form_input: Option<BTreeMap<String, String>>,
}

impl Reply {
    /// Starts an empty reply with the given status.
    #[must_use]
    pub const fn status(status: u16) -> Self {
        Self { status, metadata: BTreeMap::new(), payload: Vec::new(), queued_flash_items: Vec::new(), form_input: None }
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

    /// Serializes `value` in the given wire `kind` and sets its content type.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Internal`] when the value cannot be encoded.
    pub fn encoded(mut self, kind: ReplyFormat, value: &JsonValue) -> Result<Self, DomainError> {
        let (payload, content_type) = match kind {
            ReplyFormat::Json => (
                orion_codec::to_json_string(value)
                    .map_err(|_e| DomainError::new(ErrorKind::Internal, "RESPONSE_JSON_ENCODE", "value is not JSON-serializable"))?
                    .into_bytes(),
                "application/json",
            ),
            ReplyFormat::Cbor => (
                orion_codec::encode_cbor(value).map_err(|e| {
                    DomainError::with_owned_message(ErrorKind::Internal, "RESPONSE_CBOR_ENCODE", format!("value is not cbor-encodable: {e}"))
                })?,
                "application/cbor",
            ),
            ReplyFormat::MsgPack => (
                orion_codec::encode_msgpack(value).map_err(|e| {
                    DomainError::with_owned_message(ErrorKind::Internal, "RESPONSE_MSGPACK_ENCODE", format!("value is not msgpack-encodable: {e}"))
                })?,
                "application/msgpack",
            ),
            ReplyFormat::Xml => (
                orion_codec::encode_xml(value).map_err(|e| {
                    DomainError::with_owned_message(ErrorKind::Internal, "RESPONSE_XML_ENCODE", format!("value is not xml-encodable: {e}"))
                })?.into_bytes(),
                "application/xml; charset=utf-8",
            ),
        };
        self.payload = payload;
        self.set_ci("content-type", String::from(content_type));
        Ok(self)
    }

    /// Serializes `value` as XML and sets the XML content type.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Internal`] when the value cannot be encoded.
    pub fn xml(self, value: &JsonValue) -> Result<Self, DomainError> {
        self.encoded(ReplyFormat::Xml, value)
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

    /// Queues a one-shot flash message read back via `RestRequest::flash_value`;
    /// the cookie is written when the reply is built.
    #[must_use]
    pub fn flash(mut self, key: &str, value: &str) -> Self {
        self.queued_flash_items.push((sanitize_flash_key(key), String::from(value)));
        self
    }

    /// Queues the given form input as an `old_input` cookie readable via
    /// `RestRequest::previous_input`.
    #[must_use]
    pub fn with_input(mut self, input: &BTreeMap<String, String>) -> Self {
        self.form_input.get_or_insert_with(BTreeMap::new).extend(input.iter().map(|(key, value)| (key.clone(), value.clone())));
        self
    }

    /// Flushes queued flash messages and form input as cookies.
    fn flush_flash_bag(&mut self) {
        for (key, value) in std::mem::take(&mut self.queued_flash_items) {
            self.append_cookie(format!("flash_{key}={}; Path=/; HttpOnly; SameSite=Lax; Max-Age=300", encode_cookie_component(&value)));
        }
        if let Some(input) = self.form_input.take() {
            // Stop adding pairs once the encoded payload exceeds a few KiB.
            let mut encoded = String::new();
            for (k, v) in &input {
                let pair = format!("{}={}", encode_cookie_component(k), encode_cookie_component(v));
                if encoded.len() + 1 + pair.len() > 3072 {
                    break;
                }
                if !encoded.is_empty() { encoded.push('&'); }
                encoded.push_str(&pair);
            }
            if !encoded.is_empty() { self.append_cookie(format!("old_input={encoded}; Path=/; HttpOnly; SameSite=Lax; Max-Age=300")); }
        }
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
    pub fn build(mut self) -> OperationOutput {
        self.flush_flash_bag();
        output(if self.status == 0 { 200 } else { self.status }, self.payload, self.metadata)
    }
}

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
pub fn file_response_in(root: &std::path::Path, relative: &std::path::Path) -> Result<OperationOutput, DomainError> {
    FileResponse::confined(root.to_path_buf(), relative.to_path_buf()).build()
}

