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
        let deadline = (effective_timeout > 0).then(|| {
            std::time::Instant::now() + std::time::Duration::from_millis(effective_timeout)
        });
        loop {
            let hop_timeout_ms = if let Some(limit) = deadline {
                let Some(rem) = limit.checked_duration_since(std::time::Instant::now()) else {
                    return Err(Self::error(
                        ErrorKind::Timeout,
                        "FACADE_TIMEOUT",
                        "outbound redirect chain exceeded total timeout budget",
                    ));
                };
                u64::try_from(rem.as_millis()).unwrap_or(u64::MAX).max(1)
            } else {
                0
            };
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
            let exchange = self.exchange_once_pinned(&current_url, &current_verb, &current_body, &current_headers, max_response_bytes, hop_timeout_ms)?;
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
            if max_hops == 0 {
                return Ok(exchange);
            }
            match super::redirect_impl::redirect_next(&current_url, &current_verb, &current_body, &current_headers, &exchange)? {
                super::redirect_impl::RedirectStep::Follow(next) => {
                    if hops >= max_hops {
                        return Err(Self::error(
                            ErrorKind::InvalidInput,
                            "FACADE_TOO_MANY_REDIRECTS",
                            "outbound redirect hop limit exceeded",
                        ));
                    }
                    current_url = next.url;
                    current_verb = next.verb;
                    current_body = next.body;
                    current_headers = next.headers;
                    hops += 1;
                }
                super::redirect_impl::RedirectStep::Return => return Ok(exchange),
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

fn unix_ms_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
}
