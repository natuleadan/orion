//! Additional request accessors: matched-route introspection,
//! content negotiation, and single-file multipart access.

use orion_contracts::DomainError;

use crate::RestRequest;

impl RestRequest<'_> {
    /// Returns the registered pattern of the route that matched
    /// this request, when dispatch recorded one.
    #[must_use]
    pub fn matched_route_pattern(&self) -> Option<&str> {
        self.matched_pattern.as_deref()
    }

    /// Returns the declared name of the matched route, when it was
    /// registered with one.
    #[must_use]
    pub fn matched_route_name(&self) -> Option<&str> {
        self.matched_name.as_deref()
    }

    /// Returns the request method token from the operation line.
    #[must_use]
    pub fn request_method(&self) -> &str {
        self.call.operation.split_once(' ').map_or(&self.call.operation, |(method, _rest)| method)
    }

    /// Returns the request path (target without the query string).
    #[must_use]
    pub fn request_path(&self) -> &str {
        let rest = self.call.operation.split_once(' ').map_or(&*self.call.operation, |(_method, rest)| rest);
        rest.split('?').next().unwrap_or(rest)
    }

    /// Returns the `charset` parameter of the request content type,
    /// when declared.
    #[must_use]
    pub fn content_charset(&self) -> Option<String> {
        let raw = self.header("content-type")?;
        for param in raw.split(';').skip(1) {
            let Some((key, value)) = param.split_once('=') else { continue };
            if key.trim().eq_ignore_ascii_case("charset") {
                let value = value.trim().trim_matches('"');
                return (!value.is_empty()).then(|| String::from(value));
            }
        }
        None
    }

    /// Returns `true` when the content type is URL-encoded form data.
    #[must_use]
    pub fn is_form_encoded(&self) -> bool {
        self.content_type().is_some_and(|ct| ct.eq_ignore_ascii_case("application/x-www-form-urlencoded"))
    }

    /// Returns `true` when the content type is multipart form data.
    #[must_use]
    pub fn is_multipart_body(&self) -> bool {
        self.content_type().is_some_and(|ct| ct.eq_ignore_ascii_case("multipart/form-data"))
    }

    /// Returns every value of `name` from the combined header
    /// representation: values split on `, ` (and on `; ` for
    /// `cookie`), trimmed, with empties dropped.
    #[must_use]
    pub fn header_values(&self, name: &str) -> Vec<String> {
        let Some(combined) = self.header(name) else { return Vec::new() };
        let separator = if name.eq_ignore_ascii_case("cookie") { ';' } else { ',' };
        combined
            .split(separator)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(String::from)
            .collect()
    }

    /// Returns the most preferred `Accept-Encoding` token by q-value.
    #[must_use]
    pub fn negotiated_encoding(&self) -> Option<String> {
        self.pick_accept_token("accept-encoding")
    }

    /// Returns the most preferred `Accept-Language` token by q-value.
    #[must_use]
    pub fn negotiated_language(&self) -> Option<String> {
        self.pick_accept_token("accept-language")
    }

    fn pick_accept_token(&self, header: &str) -> Option<String> {
        let raw = self.header(header)?;
        let mut best: Option<(u32, &str)> = None;
        for part in raw.split(',') {
            let mut params = part.split(';');
            let token = params.next().unwrap_or("").trim();
            if token.is_empty() || token == "*" {
                continue;
            }
            let mut quality = 1_000_u32;
            let mut valid = true;
            for param in params {
                let param = param.trim();
                if let Some((key, value)) = param.split_once('=')
                    && key.trim().eq_ignore_ascii_case("q")
                {
                    match parse_q_milli(value.trim()) {
                        Some(parsed) => quality = parsed,
                        None => valid = false,
                    }
                }
            }
            if !valid || quality == 0 {
                continue;
            }
            if best.is_none_or(|(best_q, _)| quality > best_q) {
                best = Some((quality, token));
            }
        }
        best.map(|(_quality, token)| String::from(token))
    }

    /// Returns the first uploaded file part named `field`, parsing
    /// the multipart body with default limits.
    ///
    /// # Errors
    ///
    /// Returns [`orion_contracts::ErrorKind::InvalidInput`] if multipart parsing fails within default limits (the parse
    /// error is propagated, never swallowed).
    pub fn form_file_part(&self, field: &str) -> Result<Option<orion_transport_rest::multipart::MultipartPart>, DomainError> {
        let form = self.parsed_multipart()?;
        Ok(form.files().iter().find(|part| part.name == field).cloned())
    }

}

/// Parses an HTTP q-value into milli-units (`1` and `1.0` to 1000,
/// `0.8` to 800); anything outside `0.0..=1.0` or non-numeric is
/// invalid and yields `None`.
fn parse_q_milli(value: &str) -> Option<u32> {
    let (whole, fraction) = value.split_once('.').unwrap_or((value, ""));
    if whole.is_empty()
        || fraction.len() > 3
        || !whole.bytes().all(|byte| byte.is_ascii_digit())
        || !fraction.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    let whole: u32 = whole.parse().ok()?;
    if whole > 1 || (whole == 1 && fraction.bytes().any(|byte| byte != b'0')) {
        return None;
    }
    let mut milli = whole.saturating_mul(1_000);
    let mut scale = 100_u32;
    for ch in fraction.chars() {
        if scale == 0 {
            break;
        }
        milli += ch.to_digit(10)? * scale;
        scale /= 10;
    }
    Some(milli.min(1_000))
}
