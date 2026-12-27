//! Response-object entry points and client-default merging for the
//! pinned outbound exchange (see `super`).

use orion_contracts::{DomainError, ErrorKind};

use super::RawExchange;
use super::OutboundScheme;
use crate::client::{ClientTarget, OutboundHttpClient};
use crate::client_interceptors::{OutboundRequestDraft, OutboundResponseDraft};

impl OutboundHttpClient {
    /// Performs one pinned exchange and returns the complete
    /// response (status, headers in wire order, decoded body)
    /// without erroring on the status code. Redirects are not
    /// followed yet (see the redirect policy wave); a 3xx response
    /// is returned as-is.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] on undeclared verbs, rejected
    /// targets, resolution/connect failures, malformed framing, or
    /// oversized bodies.
    pub fn fetch_response_method(
        &self,
        target: &ClientTarget,
        verb: &str,
        body: &[u8],
        headers: &[(String, String)],
        max_response_bytes: u64,
        timeout_ms: u64,
    ) -> Result<crate::client::OutboundResponse, DomainError> {
        let verb = crate::request_descriptor::OutboundVerb::parse_flexible(verb)?;
        let url = Self::url_target(target)?;
        let exchange = self.pinned_exchange(&url, &verb, body, headers, max_response_bytes, timeout_ms, super::MutatorPolicy::Apply)?;
        let decoded = Self::decode_body(&exchange.headers, &exchange.body, exchange.body_cap, super::decode_impl::HtmlPolicy::Allow)?;
        let mut draft = OutboundResponseDraft { status: exchange.status, headers: exchange.headers, body: decoded };
        self.apply_response_mutators(&mut draft)?;
        Ok(crate::client::OutboundResponse { status: draft.status, headers: draft.headers, body: draft.body })
    }

    /// Performs a `GET` exchange and returns the complete response
    /// (see [`Self::fetch_response_method`]).
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] on the same conditions as
    /// [`Self::fetch_response_method`].
    pub fn fetch_response(
        &self,
        target: &ClientTarget,
        max_response_bytes: u64,
        timeout_ms: u64,
    ) -> Result<crate::client::OutboundResponse, DomainError> {
        self.fetch_response_method(target, "GET", &[], &[], max_response_bytes, timeout_ms)
    }

    fn url_target(target: &ClientTarget) -> Result<String, DomainError> {
        match target {
            ClientTarget::Url(url) => Ok(url.clone()),
            ClientTarget::Unix(_) => Err(Self::error(
                ErrorKind::InvalidInput,
                "FACADE_UNSUPPORTED_FETCH",
                "unix sockets have no response-object path; use fetch_unix_method",
            )),
        }
    }

    /// Merges client-level defaults under the per-call values and
    /// runs one pinned exchange, returning the raw (still encoded)
    /// body for the caller's status policy to finalize.
    #[expect(clippy::too_many_arguments, reason = "pinned exchange mirrors the fetch parameter style plus the mutator policy")]
    pub(crate) fn pinned_exchange(
        &self,
        url: &str,
        verb: &str,
        body: &[u8],
        headers: &[(String, String)],
        max_response_bytes: u64,
        timeout_ms: u64,
        mutator_policy: super::MutatorPolicy,
    ) -> Result<RawExchange, DomainError> {
        let effective_url = self.apply_default_query(url);
        let effective_headers = self.merge_default_headers(headers);
        let effective_timeout = if timeout_ms == 0 && self.defaults.default_timeout_ms > 0 {
            self.defaults.default_timeout_ms
        } else {
            timeout_ms
        };
        let mut draft = OutboundRequestDraft {
            verb: String::from(verb),
            target: effective_url,
            headers: effective_headers,
            body: body.to_vec(),
        };
        if mutator_policy == super::MutatorPolicy::Apply {
            self.apply_request_mutators(&mut draft)?;
        }
        let mut current_url = draft.target;
        let mut current_verb = draft.verb;
        let mut current_body = draft.body;
        let mut current_headers = draft.headers;
        let mut injected_cookie: Option<String> = None;
        let mut hops = 0_u32;
        loop {
            if let Some(old) = injected_cookie.take() {
                current_headers.retain(|(name, value)| !(name.eq_ignore_ascii_case("cookie") && *value == old));
            }
            if let Some(store) = &self.cookie_store
                && !current_headers.iter().any(|(name, _)| name.eq_ignore_ascii_case("cookie"))
                && let Ok((scheme, authority, path)) = OutboundHttpClient::split_target(&current_url)
            {
                let host = super::authority_host(&authority);
                if let Some(value) = store.cookie_header_for(&host, &path, if scheme == OutboundScheme::Https { "https" } else { "http" }, unix_ms_now()) {
                    current_headers.push((String::from("Cookie"), value.clone()));
                    injected_cookie = Some(value);
                }
            }
            self.validate_target(&ClientTarget::Url(current_url.clone()))?;
            let exchange = self.exchange_once_pinned(&current_url, &current_verb, &current_body, &current_headers, max_response_bytes, effective_timeout)?;
            if let Some(store) = &self.cookie_store
                && let Ok((scheme, authority, path)) = OutboundHttpClient::split_target(&current_url)
            {
                let host = super::authority_host(&authority);
                let set_cookies: Vec<String> = exchange
                    .headers
                    .iter()
                    .filter(|(name, _)| name.eq_ignore_ascii_case("set-cookie"))
                    .map(|(_, value)| value.clone())
                    .collect();
                store.store_from_headers(&host, &path, if scheme == OutboundScheme::Https { "https" } else { "http" }, &set_cookies, unix_ms_now());
            }
            if !(300..400).contains(&exchange.status) {
                return Ok(exchange);
            }
            let Some(max_hops) = self.redirect_policy.max_hops() else {
                return Ok(exchange);
            };
            if hops >= max_hops {
                return Ok(exchange);
            }
            match redirect_next(&current_url, &current_verb, &current_body, &current_headers, &exchange)? {
                RedirectStep::Follow(next) => {
                    current_url = next.url;
                    current_verb = next.verb;
                    current_body = next.body;
                    current_headers = next.headers;
                    hops += 1;
                }
                RedirectStep::Return => return Ok(exchange),
            }
        }
    }

    fn apply_default_query(&self, url: &str) -> String {
        if self.defaults.query_params.is_empty() {
            return url.to_string();
        }
        let (head, fragment) = match url.split_once('#') {
            Some((before, frag)) => (before, format!("#{frag}")),
            None => (url, String::new()),
        };
        let existing_keys: Vec<String> = head
            .split_once('?')
            .map_or_else(Vec::new, |(_before, query)| {
                query
                    .split('&')
                    .map(|pair| pair.split('=').next().unwrap_or("").to_string())
                    .collect()
            });
        let fresh: Vec<&(String, String)> = self
            .defaults
            .query_params
            .iter()
            .filter(|(key, _)| !existing_keys.iter().any(|existing| existing.eq_ignore_ascii_case(&crate::request_descriptor::percent_encode(key))))
            .collect();
        if fresh.is_empty() {
            return url.to_string();
        }
        let separator = if head.contains('?') { '&' } else { '?' };
        let encoded: Vec<String> = fresh
            .iter()
            .map(|(key, value)| format!("{}={}", crate::request_descriptor::percent_encode(key), crate::request_descriptor::percent_encode(value)))
            .collect();
        format!("{head}{separator}{}{fragment}", encoded.join("&"))
    }

    fn merge_default_headers(&self, headers: &[(String, String)]) -> Vec<(String, String)> {
        let mut merged: Vec<(String, String)> = self
            .defaults
            .headers
            .iter()
            .filter(|(name, _)| !headers.iter().any(|(explicit, _)| explicit.eq_ignore_ascii_case(name)))
            .cloned()
            .collect();
        if let Some(user_agent) = &self.defaults.user_agent
            && !headers.iter().any(|(name, _)| name.eq_ignore_ascii_case("user-agent"))
            && !merged.iter().any(|(name, _)| name.eq_ignore_ascii_case("user-agent"))
        {
            merged.push((String::from("User-Agent"), user_agent.clone()));
        }
        merged.extend(headers.iter().cloned());
        merged
    }

}

#[derive(Debug)]
enum RedirectStep {
    Follow(RedirectNext),
    Return,
}

#[derive(Debug)]
struct RedirectNext {
    url: String,
    verb: String,
    body: Vec<u8>,
    headers: Vec<(String, String)>,
}

fn redirect_next(
    current_url: &str,
    current_verb: &str,
    current_body: &[u8],
    current_headers: &[(String, String)],
    exchange: &RawExchange,
) -> Result<RedirectStep, DomainError> {
    let upper = current_verb.to_ascii_uppercase();
    // Eligibility first: a response we would not follow anyway is
    // returned as-is, never turned into a location error.
    let convertible = (301..=303).contains(&exchange.status)
        && matches!(upper.as_str(), "HEAD" | "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS");
    let preserve = matches!(exchange.status, 307 | 308);
    if !convertible && !preserve {
        return Ok(RedirectStep::Return);
    }
    let unsupported = || DomainError::new(ErrorKind::InvalidInput, "FACADE_REDIRECT_LOCATION_UNSUPPORTED", "redirect location form is not followable");
    let Some(location) = exchange
        .headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("location"))
        .map(|(_, value)| value.trim().to_string())
    else {
        return Ok(RedirectStep::Return);
    };
    if location.bytes().any(|byte| byte <= 0x20 || byte == 0x7f) {
        return Err(unsupported());
    }
    let (scheme, authority, _path) = OutboundHttpClient::split_target(current_url)?;
    let (next_url, next_scheme) = if let Some((next_scheme, _rest)) = location.split_once("://") {
        if !next_scheme.eq_ignore_ascii_case("http") && !next_scheme.eq_ignore_ascii_case("https") {
            return Err(unsupported());
        }
        (location.clone(), if next_scheme.eq_ignore_ascii_case("https") { OutboundScheme::Https } else { OutboundScheme::Http })
    } else if location.starts_with('/') && !location.starts_with("//") {
        let scheme_name = if scheme == OutboundScheme::Https { "https" } else { "http" };
        (format!("{scheme_name}://{authority}{location}"), scheme)
    } else {
        return Err(unsupported());
    };
    if scheme == OutboundScheme::Https && next_scheme == OutboundScheme::Http {
        return Err(DomainError::new(ErrorKind::Forbidden, "FACADE_REDIRECT_DOWNGRADE", "refusing https to http redirect downgrade"));
    }
    let strip_entity_headers = convertible;
    let (next_verb, next_body) = if convertible {
        if upper == "HEAD" { (String::from("HEAD"), Vec::new()) } else { (String::from("GET"), Vec::new()) }
    } else {
        (upper, current_body.to_vec())
    };
    let cross_host = normalized_authority(scheme, &authority) != normalized_authority(next_scheme, &next_authority(&next_url));
    let headers: Vec<(String, String)> = current_headers
        .iter()
        .filter(|(name, _)| {
            !(strip_entity_headers && (name.eq_ignore_ascii_case("content-length") || name.eq_ignore_ascii_case("content-type")))
                && !(cross_host && is_sensitive_redirect_header(name))
        })
        .cloned()
        .collect();
    Ok(RedirectStep::Follow(RedirectNext { url: next_url, verb: next_verb, body: next_body, headers }))
}

fn is_sensitive_redirect_header(name: &str) -> bool {
    [
        "authorization",
        "cookie",
        "proxy-authorization",
        "x-api-key",
        "x-auth-token",
        "x-access-token",
    ]
    .iter()
    .any(|sensitive| name.eq_ignore_ascii_case(sensitive))
}

fn next_authority(url: &str) -> String {
    OutboundHttpClient::split_target(url).map_or_else(|_e| String::new(), |(_scheme, authority, _path)| authority)
}

fn normalized_authority(scheme: OutboundScheme, authority: &str) -> String {
    let host = super::authority_host(authority).to_ascii_lowercase();
    let default_port = if scheme == OutboundScheme::Https { 443 } else { 80 };
    let port = authority_port(authority).unwrap_or(default_port);
    format!("{host}:{port}")
}

fn authority_port(authority: &str) -> Option<u32> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (_inside, tail) = rest.split_once(']')?;
        return tail.strip_prefix(':')?.parse().ok();
    }
    let (_head, tail) = authority.rsplit_once(':')?;
    tail.parse().ok()
}

fn unix_ms_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod redirect_tests {
    use super::*;

    fn exchange(status: u16, location: &str) -> RawExchange {
        RawExchange {
            status,
            headers: vec![(String::from("location"), String::from(location))],
            body: Vec::new(),
            body_cap: 4096,
        }
    }

    #[test]
    fn downgrade_redirect_is_refused() {
        let headers = vec![(String::from("authorization"), String::from("Bearer x"))];
        let err = redirect_next("https://example.com/a", "GET", &[], &headers, &exchange(302, "http://example.com/b"))
            .expect_err("downgrade refused");
        assert_eq!(err.code(), "FACADE_REDIRECT_DOWNGRADE");
    }

    #[test]
    fn post_302_becomes_get_without_entity_headers() {
        let headers = vec![
            (String::from("content-type"), String::from("application/json")),
            (String::from("content-length"), String::from("7")),
        ];
        match redirect_next("http://example.com/a", "POST", b"payload", &headers, &exchange(302, "/b")).expect("follow") {
            RedirectStep::Follow(next) => {
                assert_eq!(next.verb, "GET");
                assert_eq!(next.body.len(), 0);
                assert_eq!(next.url, "http://example.com/b");
                assert!(next.headers.iter().all(|(name, _)| !name.eq_ignore_ascii_case("content-type")));
            }
            RedirectStep::Return => panic!("302 POST must follow as GET"),
        }
    }

    #[test]
    fn query_301_is_returned_not_converted_and_cross_host_strips_auth() {
        match redirect_next("http://example.com/a", "QUERY", b"q", &[], &exchange(301, "/b")).expect("return") {
            RedirectStep::Return => {}
            RedirectStep::Follow(_) => panic!("QUERY must not be converted to GET"),
        }
        let headers = vec![(String::from("authorization"), String::from("Bearer x"))];
        match redirect_next("http://example.com/a", "POST", b"data", &headers, &exchange(307, "http://other.test/b")).expect("follow") {
            RedirectStep::Follow(next) => {
                assert_eq!(next.verb, "POST");
                assert_eq!(next.body, b"data");
                assert!(next.headers.iter().all(|(name, _)| !name.eq_ignore_ascii_case("authorization")), "cross-host strips credentials");
            }
            RedirectStep::Return => panic!("307 must be followed with preserved method"),
        }
    }

    #[test]
    fn bare_relative_location_is_unsupported() {
        let err = redirect_next("http://example.com/a", "GET", &[], &[], &exchange(302, "?page=2")).expect_err("bare relative rejected");
        assert_eq!(err.code(), "FACADE_REDIRECT_LOCATION_UNSUPPORTED");
    }
}
