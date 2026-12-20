//! Extended request accessors for [`super::RestRequest`]: client
//! address/host/scheme derivation, content negotiation checks, form and
//! multipart views, typed getters with default-on-error, locals/deadline
//! passthrough, and redirect/flash/form-input helpers.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use orion_contracts::{DomainError, ErrorKind, OperationOutput};
use orion_codec::JsonValue;

use super::{RestRequest, split_operation};

impl RestRequest<'_> {
    /// Returns the trusted client IP (server-injected `x-real-ip`), when present.
    #[must_use]
    pub fn ip(&self) -> Option<IpAddr> {
        self.header("x-real-ip").and_then(|value| value.trim().parse::<IpAddr>().ok())
    }

    /// Returns the forwarded client chain when a trusted proxy saw the
    /// request (`x-real-ip` plus a parseable `x-forwarded-for` list),
    /// otherwise just the trusted client IP, when any.
    #[must_use]
    pub fn ips(&self) -> Vec<IpAddr> {
        if self.header("x-real-ip").is_none() {
            return self.ip().into_iter().collect();
        }
        match self.header("x-forwarded-for") {
            Some(chain) => {
                let parsed: Vec<IpAddr> = chain.split(',').filter_map(|part| part.trim().parse::<IpAddr>().ok()).collect();
                if parsed.is_empty() {
                    self.ip().into_iter().collect()
                } else {
                    parsed
                }
            }
            None => self.ip().into_iter().collect(),
        }
    }

    /// Returns `true` when the server-injected `x-real-ip` header holds a
    /// parseable client address. On framework dispatch paths that header is
    /// overwritten during sanitization, so its presence means the peer was
    /// identified by the server itself; direct invoker use must sanitize
    /// inbound headers first for this to hold.
    #[must_use]
    pub fn is_proxy_trusted(&self) -> bool {
        self.ip().is_some()
    }

    /// Returns the request `Host` header value, when present.
    #[must_use]
    pub fn host(&self) -> Option<&str> {
        self.header("host")
    }

    /// Returns the hostname part of `Host` (port and brackets stripped).
    #[must_use]
    pub fn hostname(&self) -> Option<String> {
        let host = self.host()?;
        match orion_security::parse_host_authority(host) {
            Ok((hostname, _port)) => Some(hostname),
            Err(_err) => None,
        }
    }

    /// Returns the request port: explicit authority port, else the trusted
    /// forwarded port, when known.
    #[must_use]
    pub fn port(&self) -> Option<u16> {
        if let Some(host) = self.host()
            && let Ok((_hostname, Some(port))) = orion_security::parse_host_authority(host)
        {
            return Some(port);
        }
        if self.is_proxy_trusted() {
            return self.header("x-forwarded-port").and_then(|value| value.trim().parse::<u16>().ok());
        }
        None
    }

    /// Returns the request scheme from a trusted `x-forwarded-proto`.
    #[must_use]
    pub fn scheme(&self) -> Option<String> {
        if !self.is_proxy_trusted() {
            return None;
        }
        self.header("x-forwarded-proto")
            .map(|value| value.split(',').next().unwrap_or("").trim().to_ascii_lowercase())
            .filter(|value| value == "http" || value == "https")
    }

    /// Returns the sub-domain labels of the hostname (all labels before the
    /// final two), e.g. `["api", "v1"]` for `api.v1.example.com`.
    #[must_use]
    pub fn subdomains(&self) -> Vec<String> {
        match self.hostname() {
            Some(hostname) if hostname.parse::<IpAddr>().is_err() => {
                let labels: Vec<&str> = hostname.split('.').filter(|label| !label.is_empty()).collect();
                if labels.len() <= 2 {
                    Vec::new()
                } else {
                    labels[..labels.len() - 2].iter().map(ToString::to_string).collect()
                }
            }
            _ => Vec::new(),
        }
    }

    /// Returns the parsed `Range` header against the body length, when present and valid.
    #[must_use]
    pub fn range(&self) -> Option<Vec<(u64, u64)>> {
        let header = self.header("range")?;
        let total = u64::try_from(self.body.len()).unwrap_or(u64::MAX);
        orion_transport_rest::router::parse_ranges_bounded(header, 16, total).ok()
    }

    /// Returns `true` when the request content type matches any pattern
    /// (`"application/json"`, `"application/*"`, `"*/json"`, or the
    /// shorthands `json`, `html`, `xml`, `form`, `text`).
    #[must_use]
    pub fn matches_content_type(&self, patterns: &[&str]) -> bool {
        let Some(actual) = self.content_type() else {
            return false;
        };
        patterns.iter().any(|pattern| media_pattern_matches(actual, pattern))
    }

    /// Negotiates `Accept` against `offered` media ranges, returning the
    /// chosen offered value when acceptable.
    #[must_use]
    pub fn accepts(&self, offered: &[&str]) -> Option<String> {
        let expanded: Vec<&str> = offered
            .iter()
            .map(|value| match value.to_ascii_lowercase().as_str() {
                "json" => "application/json",
                "html" => "text/html",
                "xml" => "application/xml",
                "text" => "text/plain",
                "form" => "application/x-www-form-urlencoded",
                _ => value,
            })
            .collect();
        let chosen = orion_transport_rest::negotiate_accept(self.header("accept"), &expanded).ok()?;
        let position = expanded.iter().position(|value| *value == chosen)?;
        offered.get(position).map(|original| String::from(*original))
    }

    /// Returns `true` when the conditional headers prove the client's copy
    /// is fresh for `etag` / `last_modified_unix_ms`. Only `GET`/`HEAD`
    /// requests can be fresh; an `If-None-Match` header decides alone when
    /// present (no `If-Modified-Since` fallthrough).
    #[must_use]
    pub fn is_fresh(&self, etag: Option<&str>, last_modified_unix_ms: Option<u64>) -> bool {
        let (method, _, _) = split_operation(&self.call.operation);
        if !(method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD")) {
            return false;
        }
        if self
            .header("cache-control")
            .is_some_and(|value| value.split(',').any(|directive| directive.trim().eq_ignore_ascii_case("no-cache")))
        {
            return false;
        }
        if let Some(header) = self.header("if-none-match") {
            if header.trim() == "*" {
                return etag.is_some();
            }
            let Some(etag) = etag else {
                return false;
            };
            let wanted = etag.trim().trim_start_matches("W/");
            return split_etag_list(header).iter().any(|candidate| candidate.trim().trim_start_matches("W/") == wanted);
        }
        if let (Some(modified_ms), Some(since)) = (last_modified_unix_ms, self.header("if-modified-since"))
            && let Some(since_seconds) = crate::http_date::parse_http_date(since)
        {
            return modified_ms / 1000 <= since_seconds;
        }
        false
    }

    /// Returns the `User-Agent` header, when present.
    #[must_use]
    pub fn user_agent(&self) -> Option<&str> {
        self.header("user-agent")
    }

    /// Returns the `Referer` header, when present.
    #[must_use]
    pub fn referer(&self) -> Option<&str> {
        self.header("referer")
    }

    /// Returns the full request URL (`scheme://host/path?query`), when a
    /// host is known; scheme defaults to `http` without trusted forwarding.
    #[must_use]
    pub fn full_url(&self) -> Option<String> {
        let host = self.host()?;
        let (_method, _path, _query) = split_operation(&self.call.operation);
        let target = self.call.operation.split_once(' ').map_or(self.call.operation.as_str(), |(_, rest)| rest);
        let scheme = self.scheme().unwrap_or_else(|| String::from("http"));
        Some(format!("{scheme}://{host}{target}"))
    }

    /// Returns the first value of URL-encoded form field `name`, when the
    /// body parses as form data.
    #[must_use]
    pub fn form_value(&self, name: &str) -> Option<String> {
        self.form_fields().get(name).cloned()
    }

    /// Returns URL-encoded form fields (first value per key); an
    /// unparseable body yields an empty map.
    #[must_use]
    pub fn form_fields(&self) -> BTreeMap<String, String> {
        if self.matches_content_type(&["multipart/form-data"]) {
            return match self.parsed_multipart() {
                Ok(form) => form
                    .fields()
                    .iter()
                    .map(|part| (part.name.clone(), String::from_utf8_lossy(&part.bytes).into_owned()))
                    .collect(),
                Err(_err) => BTreeMap::new(),
            };
        }
        if !self.matches_content_type(&["application/x-www-form-urlencoded"]) && self.content_type().is_some_and(|ct| !ct.is_empty()) {
            return BTreeMap::new();
        }
        let text = String::from_utf8_lossy(self.body);
        match orion_transport_rest::parse_form_urlencoded(&text, orion_transport_rest::router::DuplicateParamPolicy::Collect) {
            Ok(map) => map
                .into_iter()
                .filter_map(|(key, mut values)| values.drain(..).next().map(|value| (key, value)))
                .collect(),
            Err(_err) => BTreeMap::new(),
        }
    }

    /// Parses the multipart form body.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] when the content type or body is
    /// not valid multipart data within default limits.
    pub fn parsed_multipart(&self) -> Result<orion_transport_rest::multipart::MultipartFields, DomainError> {
        self.parsed_multipart_with_limits(orion_transport_rest::multipart::MultipartLimits::default())
    }

    /// Parses the multipart form body with explicit `limits`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] when the content type or body is
    /// not valid multipart data within `limits`.
    pub fn parsed_multipart_with_limits(
        &self,
        limits: orion_transport_rest::multipart::MultipartLimits,
    ) -> Result<orion_transport_rest::multipart::MultipartFields, DomainError> {
        let content_type = self.header("content-type").unwrap_or("");
        let parts = orion_transport_rest::multipart::parse_multipart(self.body, content_type, limits)
            .map_err(|err| {
                DomainError::with_owned_message(ErrorKind::InvalidInput, "MULTIPART_INVALID", format!("invalid multipart body: {err}"))
            })?;
        Ok(orion_transport_rest::multipart::MultipartFields::from_parts(parts))
    }

    /// Saves the uploaded file part named `field_name` into `dir` under its
    /// sanitized base file name and returns the written path.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when no such file part exists, the file name
    /// is unusable, or writing fails.
    pub fn save_form_file(&self, field_name: &str, dir: &Path) -> Result<PathBuf, DomainError> {
        let form = self.parsed_multipart()?;
        let part = form
            .files()
            .iter()
            .find(|part| part.name == field_name)
            .ok_or_else(|| DomainError::new(ErrorKind::InvalidInput, "SAVE_FILE_NO_PART", "no file part with that field name"))?;
        let raw_name = part.filename.as_deref().unwrap_or("");
        let file_name = Path::new(raw_name.replace('\\', "/").as_str())
            .file_name()
            .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
        if file_name.is_empty()
            || file_name == "."
            || file_name == ".."
            || file_name.contains("..")
            || file_name.bytes().any(|b| b < 0x20 || b == 0x7f)
            || orion_security::contains_bidi_control(&file_name)
        {
            return Err(DomainError::new(ErrorKind::InvalidInput, "SAVE_FILE_NAME", "uploaded file name is unusable"));
        }
        std::fs::create_dir_all(dir).map_err(|e| {
            DomainError::with_owned_message(ErrorKind::Internal, "SAVE_FILE_FAILED", format!("cannot create destination directory: {e}"))
        })?;
        let dest = dir.join(&file_name);
        if dest.is_symlink() {
            return Err(DomainError::new(ErrorKind::Internal, "SAVE_FILE_FAILED", "destination is a symbolic link"));
        }
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&dest)
            .and_then(|mut file| std::io::Write::write_all(&mut file, &part.bytes))
            .map_err(|e| {
                DomainError::with_owned_message(ErrorKind::Internal, "SAVE_FILE_FAILED", format!("cannot write uploaded file: {e}"))
            })?;
        Ok(dest)
    }

    /// Returns path parameter `name` parsed as `T`, or `default` when
    /// absent or unparseable.
    #[must_use]
    pub fn param_typed_or<T>(&self, name: &str, default: T) -> T
    where
        T: core::str::FromStr,
    {
        typed_or(self.param(name), default)
    }

    /// Returns query parameter `name` parsed as `T`, or `default` when
    /// absent or unparseable.
    #[must_use]
    pub fn query_typed_or<T>(&self, name: &str, default: T) -> T
    where
        T: core::str::FromStr,
    {
        typed_or(self.query_param(name), default)
    }

    /// Returns header `name` parsed as `T`, or `default` when absent or
    /// unparseable.
    #[must_use]
    pub fn header_typed_or<T>(&self, name: &str, default: T) -> T
    where
        T: core::str::FromStr,
    {
        typed_or(self.header(name), default)
    }

    /// Creates a binder over this request.
    #[must_use]
    pub fn bind(&self) -> crate::binder::CallBinder<'_> {
        crate::binder::CallBinder::new(self)
    }

    /// Builds a `303` redirect to the named route `name` with `params`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when the name is unknown, a required value
    /// is missing, or the built target is unsafe.
    pub fn redirect_route(&self, name: &str, params: &[(&str, &str)]) -> Result<OperationOutput, DomainError> {
        let url = self
            .url_for_route(name, params)
            .ok_or_else(|| DomainError::new(ErrorKind::InvalidInput, "ROUTE_NAME_UNKNOWN", "no such named route or missing parameter"))?;
        crate::respond::redirect(orion_transport_rest::redirect::RedirectStatus::SeeOther, &url)
    }

    /// Builds a `303` redirect back to the same-host `Referer`, or to
    /// `fallback` when no safe referer is present.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when the chosen target is unsafe.
    pub fn redirect_back(&self, fallback: &str) -> Result<OperationOutput, DomainError> {
        let target = orion_transport_rest::redirect::back_target_from_referer(self.header("referer"), self.host().unwrap_or(""))
            .unwrap_or_else(|| String::from(fallback));
        crate::respond::redirect(orion_transport_rest::redirect::RedirectStatus::SeeOther, &target)
    }

    /// Formats `value` by content negotiation over JSON, CBOR, `MessagePack`,
    /// XML, and plain text (the JSON text rendered as text). The response
    /// carries `Vary: Accept`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::NotAcceptable`] when an `Accept` header matches
    /// none of the offered representations, and [`ErrorKind::Internal`]
    /// when the value cannot be encoded.
    pub fn format_response(&self, value: &JsonValue) -> Result<OperationOutput, DomainError> {
        let offered = ["application/json", "application/cbor", "application/msgpack", "application/vnd.msgpack", "application/xml", "text/xml", "text/plain"];
        let accept = self.header("accept").filter(|value| !value.trim().is_empty());
        let mut out = match orion_transport_rest::negotiate_accept(accept, &offered) {
            Ok("application/cbor") => crate::respond::Reply::status(200).cbor(value)?.build(),
            Ok("application/msgpack" | "application/vnd.msgpack") => crate::respond::Reply::status(200).msgpack(value)?.build(),
            Ok("application/xml" | "text/xml") => crate::respond::Reply::status(200).xml(value)?.build(),
            Ok("text/plain") => {
                let codec = self.ctx.extension_state::<crate::state::DispatchExtensions>().and_then(|ext| ext.json_codec.clone());
                let text = match codec {
                    Some(codec) => codec.encode(value).map_err(|e| DomainError::with_owned_message(ErrorKind::Internal, "RESPONSE_JSON_ENCODE", format!("value is not JSON-serializable: {e}")))?,
                    None => orion_codec::to_json_string(value).map_err(|_e| DomainError::new(ErrorKind::Internal, "RESPONSE_JSON_ENCODE", "value is not JSON-serializable"))?,
                };
                crate::respond::Reply::status(200).content_type("text/plain; charset=utf-8").bytes(text.into_bytes()).build()
            }
            Ok(_) => self.json_with_codec(value)?,
            Err(_err) if accept.is_some() => {
                return Err(DomainError::new(ErrorKind::NotAcceptable, "RESPONSE_NOT_ACCEPTABLE", "no offered representation is acceptable"));
            }
            Err(_err) => self.json_with_codec(value)?,
        };
        match out.metadata.iter_mut().find(|(key, _)| key.eq_ignore_ascii_case("vary")) {
            Some((_, existing)) => {
                if !existing.split(',').any(|token| token.trim().eq_ignore_ascii_case("accept")) {
                    existing.push_str(", Accept");
                }
            }
            None => {
                out.metadata.insert(String::from("vary"), String::from("Accept"));
            }
        }
        Ok(out)
    }

    fn json_with_codec(&self, value: &JsonValue) -> Result<OperationOutput, DomainError> {
        match self.ctx.extension_state::<crate::state::DispatchExtensions>().and_then(|extensions| extensions.json_codec.clone()) {
            Some(codec) => {
                let text = codec.encode(value).map_err(|e| {
                    DomainError::with_owned_message(ErrorKind::Internal, "RESPONSE_JSON_ENCODE", format!("value is not JSON-serializable: {e}"))
                })?;
                Ok(crate::respond::Reply::status(200).content_type("application/json").bytes(text.into_bytes()).build())
            }
            None => crate::respond::json(200, value),
        }
    }
}

fn media_pattern_matches(actual: &str, pattern: &str) -> bool {
    match pattern.to_ascii_lowercase().as_str() {
        "json" => return actual.eq_ignore_ascii_case("application/json") || actual.to_ascii_lowercase().ends_with("+json"),
        "html" => return actual.eq_ignore_ascii_case("text/html"),
        "xml" => return actual.eq_ignore_ascii_case("application/xml") || actual.eq_ignore_ascii_case("text/xml"),
        "form" => return actual.eq_ignore_ascii_case("application/x-www-form-urlencoded"),
        "text" => return actual.split('/').next().is_some_and(|kind| kind.eq_ignore_ascii_case("text")),
        _ => {}
    }
    if actual.is_empty() {
        return false;
    }
    let pattern = pattern.split(';').next().unwrap_or(pattern).trim();
    let (actual_kind, actual_sub) = actual.split_once('/').unwrap_or((actual, ""));
    let (pattern_kind, pattern_sub) = pattern.split_once('/').unwrap_or((pattern, ""));
    (pattern_kind == "*" || pattern_kind.eq_ignore_ascii_case(actual_kind))
        && (pattern_sub == "*" || pattern_sub.eq_ignore_ascii_case(actual_sub))
}

impl core::fmt::Debug for RestRequest<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("RestRequest")
            .field("operation", &self.call.operation)
            .field("params", &self.params.len())
            .field("query", &self.query.len())
            .field("headers", &self.headers.len())
            .field("body_len", &self.body.len())
            .finish_non_exhaustive()
    }
}

fn typed_or<T>(raw: Option<&str>, default: T) -> T
where
    T: core::str::FromStr,
{
    match raw.map(str::trim) {
        Some(value) if !value.is_empty() => T::from_str(value).unwrap_or(default),
        _ => default,
    }
}

/// Splits an `If-None-Match` list honoring quoted commas inside etags.
fn split_etag_list(header: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    for ch in header.chars() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
                current.push(ch);
            }
            ',' if !in_quotes => out.push(std::mem::take(&mut current)),
            _ => current.push(ch),
        }
    }
    if !current.trim().is_empty() {
        out.push(current);
    }
    out
}
