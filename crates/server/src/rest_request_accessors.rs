//! Additional request accessors: matched-route introspection,
//! content negotiation, and single-file multipart access.

use orion_contracts::DomainError;

use crate::RestRequest;

impl RestRequest<'_> {
    /// Returns the value captured by a `:param` label of the
    /// matched domain host pattern, when matched.
    #[must_use]
    pub fn domain_param(&self, name: &str) -> Option<&str> {
        self.host_route_params.get(name).map(String::as_str)
    }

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

    /// Returns the accepted language ranges from `Accept-Language`
    /// in preference order (q descending, wire order for ties;
    /// `q=0` and invalid ranges excluded, `*` kept as a range).
    #[must_use]
    pub fn accepted_languages(&self) -> Vec<String> {
        self.accept_ranges("accept-language").0
    }

    /// Picks the best available language for this request using
    /// RFC 4647 lookup: ranges are tried in preference order and
    /// progressively truncated (`zh-Hans-CN` then `zh-Hans` then
    /// `zh`); a range also matches an available tag it prefixes.
    #[must_use]
    pub fn language_matches<'a>(&self, available: &[&'a str]) -> Option<&'a str> {
        let (ranges, refused) = self.accept_ranges("accept-language");
        let is_refused = |tag: &str| refused.iter().any(|range| tag.eq_ignore_ascii_case(range) || tag.get(..range.len()).is_some_and(|head| head.eq_ignore_ascii_case(range)) && tag.as_bytes().get(range.len()) == Some(&b'-'));
        for range in ranges {
            if range == "*" {
                return available.iter().copied().find(|tag| !is_refused(tag));
            }
            let mut candidate = range.as_str();
            loop {
                if let Some(found) = available.iter().find(|tag| tag.eq_ignore_ascii_case(candidate) && !is_refused(tag)) {
                    return Some(found);
                }
                if let Some(found) = available.iter().find(|tag| !is_refused(tag)
                    && tag.len() > candidate.len()
                    && tag.get(..candidate.len()).is_some_and(|head| head.eq_ignore_ascii_case(candidate))
                    && tag.as_bytes().get(candidate.len()) == Some(&b'-'))
                {
                    return Some(found);
                }
                match candidate.rsplit_once('-') {
                    Some((parent, _last)) => candidate = parent,
                    None => break,
                }
            }
        }
        None
    }

    /// Picks the best available language using extended filtering:
    /// ranges are tried in preference order and a range matches a
    /// tag when its subtags align with the tag's, with `*` standing
    /// for any run of subtags (so `de-*-DE` matches `de-CH-DE`).
    /// Languages refused with `q=0` never match.
    #[must_use]
    pub fn language_matches_extended<'a>(&self, available: &[&'a str]) -> Option<&'a str> {
        let (ranges, refused) = self.accept_ranges("accept-language");
        let is_refused = |tag: &str| refused.iter().any(|range| extended_tag_matches(range, tag) || tag.eq_ignore_ascii_case(range) || tag.get(..range.len()).is_some_and(|head| head.eq_ignore_ascii_case(range)) && tag.as_bytes().get(range.len()) == Some(&b'-'));
        for range in &ranges {
            if let Some(found) = available.iter().copied().find(|tag| !is_refused(tag) && extended_tag_matches(range, tag)) {
                return Some(found);
            }
        }
        None
    }

    fn accept_ranges(&self, header: &str) -> (Vec<String>, Vec<String>) {
        let Some(raw) = self.header(header) else { return (Vec::new(), Vec::new()) };
        let mut scored: Vec<(u32, usize, String)> = Vec::new();
        let mut refused: Vec<String> = Vec::new();
        for (index, part) in raw.split(',').enumerate() {
            let mut params = part.split(';');
            let token = params.next().unwrap_or("").trim();
            if token.is_empty() || !valid_language_token(token) {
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
            if !valid { continue; }
            if quality == 0 {
                refused.push(String::from(token));
            } else {
                scored.push((quality, index, String::from(token)));
            }
        }
        scored.sort_by(|left, right| right.0.cmp(&left.0).then(left.1.cmp(&right.1)));
        (scored.into_iter().map(|(_quality, _index, token)| token).collect(), refused)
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

/// Whether `token` is a syntactically valid language range:
/// alphanumeric subtags joined by single hyphens, where a whole
/// subtag may also be `*` (extended filtering wildcard).
/// Whether `tag` matches `range` under extended filtering: the
/// first subtags must agree (or the range opens with `*`), a `*`
/// range subtag skips any number of tag subtags, concrete range
/// subtags slide forward over longer tag subtags, and a
/// single-character tag subtag blocks the slide.
fn extended_tag_matches(range: &str, tag: &str) -> bool {
    if tag.is_empty() {
        return false;
    }
    let range_subtags: Vec<&str> = range.split('-').collect();
    let tag_subtags: Vec<&str> = tag.split('-').collect();
    if range_subtags[0] != "*" && !range_subtags[0].eq_ignore_ascii_case(tag_subtags[0]) {
        return false;
    }
    let (mut range_idx, mut tag_idx) = (1_usize, 1_usize);
    while range_idx < range_subtags.len() {
        if range_subtags[range_idx] == "*" {
            range_idx += 1;
            continue;
        }
        if tag_idx >= tag_subtags.len() {
            return false;
        }
        if range_subtags[range_idx].eq_ignore_ascii_case(tag_subtags[tag_idx]) {
            range_idx += 1;
            tag_idx += 1;
            continue;
        }
        if tag_subtags[tag_idx].len() == 1 {
            return false;
        }
        tag_idx += 1;
    }
    true
}

fn valid_language_token(token: &str) -> bool {
    !token.is_empty()
        && token.split('-').all(|subtag| !subtag.is_empty() && (subtag == "*" || subtag.bytes().all(|b| b.is_ascii_alphanumeric())))
}

#[cfg(test)]
mod extended_language_tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use orion_contracts::{CallContext, CancellationToken, CorrelationId, OperationCall, ProjectionRole, ReadConsistency, TenantScope};

    use crate::RestRequest;

    fn request_with_headers(headers: &[(&str, &str)]) -> RestRequest<'static> {
        let ctx: &'static CallContext = Box::leak(Box::new(CallContext::new(
            TenantScope::default(),
            CorrelationId::default(),
            CancellationToken::new(),
            ReadConsistency::default(),
            ProjectionRole::default(),
        )));
        let call: &'static OperationCall = Box::leak(Box::new(OperationCall {
            operation: String::from("GET / HTTP/1.1"),
            payload: Vec::new(),
            metadata: BTreeMap::new(),
        }));
        RestRequest {
            ctx,
            call,
            params: BTreeMap::new(),
            query: BTreeMap::new(),
            headers: headers.iter().map(|(k, v)| (String::from(*k), String::from(*v))).collect(),
            body: b"",
            route_names: Arc::new(BTreeMap::new()),
            app_state: None,
            matched_pattern: None,
            matched_name: None,
            binders: Arc::new(BTreeMap::new()),
            bind_validator: None,
            host_route_params: BTreeMap::new(),
        }
    }

    fn request_with_language(header_value: &str) -> RestRequest<'static> {
        request_with_headers(&[("accept-language", header_value)])
    }

    #[test]
    fn extended_filtering_matches_wildcard_subtags() {
        let req = request_with_language("de-*-DE");
        assert_eq!(req.language_matches_extended(&["de-CH-DE", "fr"]), Some("de-CH-DE"));
        assert_eq!(req.language_matches(&["de-CH-DE"]), Some("de-CH-DE"), "lookup only matches by truncating the range to de");
        let req = request_with_language("zh-Hans-*, en;q=0.9");
        assert_eq!(req.language_matches_extended(&["en", "zh-Hans-CN"]), Some("zh-Hans-CN"));
    }

    #[test]
    fn extended_filtering_honors_singleton_barrier_and_refusals() {
        // Tag subtag `a` is a singleton: the slide toward `foo` is blocked.
        let req = request_with_language("x-foo");
        assert_eq!(req.language_matches_extended(&["x-a-foo"]), None);
        let req = request_with_language("de-*-DE;q=0, *;q=0.5");
        assert_eq!(req.language_matches_extended(&["de-CH-DE", "fr"]), Some("fr"), "refused tag skipped, wildcard picks next");
    }

    #[test]
    fn client_copy_delegates_to_shared_etag_matching() {
        let weak = request_with_headers(&[("if-none-match", "W/\"v1\"")]);
        assert!(weak.client_copy_is_fresh(Some("\"v1\""), None), "weak candidate matches strong current");
        let bare = request_with_headers(&[("if-none-match", "v1")]);
        assert!(!bare.client_copy_is_fresh(Some("\"v1\""), None), "unquoted candidate is malformed");
        let double_weak = request_with_headers(&[("if-none-match", "W/W/\"v1\"")]);
        assert!(!double_weak.client_copy_is_fresh(Some("\"v1\""), None), "double weak prefix is malformed");
        let list = request_with_headers(&[("if-none-match", "\"a\", \"v1\"")]);
        assert!(list.client_copy_is_fresh(Some("\"v1\""), None), "list member matches");
        let unquoted_current = request_with_headers(&[("if-none-match", "\"v1\"")]);
        assert!(!unquoted_current.client_copy_is_fresh(Some("v1"), None), "unquoted current etag is malformed");
    }
}
