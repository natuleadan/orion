//! Response policies: CORS preflight short-circuit and egress headers.
//!
//! Pure policy helpers behind `Pipeline`; the child module shares the parent
//! root for internal access.

use std::collections::BTreeMap;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use orion_contracts::{DomainError, ErrorKind, OperationOutput};
use orion_security::{CsrfCookieMode, generate_csrf_token};

use super::identity::csrf_cookie;
use super::stages::denied;
use super::{Pipeline, PipelineRequest};
use crate::route_policies::{CsrfEnforcement, RoutePolicy};

static CSRF_SEQ: AtomicU64 = AtomicU64::new(1);

fn mint_csrf_token(previous: Option<&str>) -> String {
    let mut seed = Vec::with_capacity(64);
    seed.extend_from_slice(&CSRF_SEQ.fetch_add(1, Ordering::Relaxed).to_le_bytes());
    let h1 = RandomState::new().build_hasher().finish();
    seed.extend_from_slice(&h1.to_le_bytes());
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    seed.extend_from_slice(&nanos.to_le_bytes());
    if let Some(prev) = previous {
        seed.extend_from_slice(prev.as_bytes());
    }
    let digest = orion_crypto::sha256(&seed);
    let mut entropy = [0_u8; 16];
    entropy.copy_from_slice(&digest[..16]);
    let mut candidate = generate_csrf_token(&entropy);
    if previous == Some(candidate.as_str()) {
        entropy[0] ^= 0xff;
        candidate = generate_csrf_token(&entropy);
    }
    candidate
}

pub(super) fn is_safe_http_method(method: &str) -> bool {
    matches!(method, "GET" | "HEAD" | "OPTIONS")
}

impl Pipeline {
    fn origin_allowed_by_predicate(&self, origin: &str) -> bool {
        self.cors_origin_predicate.as_ref().is_some_and(|pred| {
            !origin.is_empty()
                && origin != "*"
                && !origin.eq_ignore_ascii_case("null")
                && !orion_security::has_crlf_or_nul(origin)
                && !orion_security::contains_bidi_control(origin)
                && pred(origin)
        })
    }

    /// Short-circuits CORS preflight requests (`Origin` + `Access-Control-Request-Method`).
    pub(super) fn handle_preflight(
        &self,
        req: &PipelineRequest<'_>,
        route: Option<(&str, &RoutePolicy)>,
    ) -> Result<Option<OperationOutput>, DomainError> {
        let Some((_, policy)) = route else {
            return Ok(None);
        };
        let Some(ref cors) = policy.cors else {
            return Ok(None);
        };
        // Non-preflight OPTIONS discovery requests fall through to the handler.
        let Some(req_method) = req
            .headers()
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("access-control-request-method"))
            .map(|(_, value)| value.trim())
            .filter(|value| !value.is_empty())
        else {
            return Ok(None);
        };
        let Some(origin) = req.headers().get("origin").map(String::as_str) else {
            return Err(denied(ErrorKind::MethodNotAllowed));
        };
        let validated = match cors.evaluate_origin_rules("OPTIONS", Some(origin), &[]) {
            orion_security::CorsOutcome::Allowed { origin: v, .. } => v,
            _ if self.origin_allowed_by_predicate(origin) => String::from(origin),
            _ => return Err(denied(ErrorKind::Forbidden)),
        };
        if !cors.allows_method(req_method) {
            return Err(denied(ErrorKind::Forbidden));
        }
        if let Some(req_headers) = req
            .headers()
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("access-control-request-headers"))
            .map(|(_, value)| value.as_str())
        {
            for token in req_headers.split(',').map(str::trim).filter(|token| !token.is_empty()) {
                if !cors.allows_header(token) {
                    return Err(denied(ErrorKind::Forbidden));
                }
            }
        }
        let private_network = req
            .headers()
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("access-control-request-private-network"))
            .map(|(_, value)| value.trim());
        let mut metadata = BTreeMap::new();
        for (name, value) in cors.preflight_response_headers(&validated, private_network) {
            metadata.insert(String::from(name), value);
        }
        if let Some((name, value)) = cors.private_network_grant(&validated, private_network) {
            metadata.insert(String::from(name), value);
        }
        Ok(Some(OperationOutput {
            status: 204,
            payload: Vec::new(),
            metadata,
        }))
    }
    /// Adds or reuses a validator over `GET`/`HEAD`/`QUERY` payloads, answering `304` on match
    /// while excluding `text/event-stream` and stripping forbidden `304` headers (RFC 9110).
    pub(super) fn apply_dynamic_etag(&self, req: &PipelineRequest<'_>, output: &mut OperationOutput) {
        if !self.dynamic_etag || output.status != 200 {
            return;
        }
        let method = req.method();
        if !method.eq_ignore_ascii_case("GET")
            && !method.eq_ignore_ascii_case("HEAD")
            && !method.eq_ignore_ascii_case("QUERY")
        {
            return;
        }
        let is_sse = output.metadata.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("content-type")
                && value
                    .split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .eq_ignore_ascii_case("text/event-stream")
        });
        if is_sse {
            return;
        }
        let existing = output
            .metadata
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("etag"))
            .map(|(_, value)| value.clone());
        let etag = if let Some(tag) = existing {
            tag
        } else if method.eq_ignore_ascii_case("HEAD") && output.payload.is_empty() {
            return;
        } else {
            let computed = weak_etag_for(&output.payload);
            output.metadata.insert(String::from("etag"), computed.clone());
            computed
        };
        let matched = req
            .headers()
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("if-none-match"))
            .is_some_and(|(_, value)| if_none_match_matches(value, &etag));
        if matched {
            output.status = 304;
            output.payload.clear();
            output.metadata.retain(|name, _| {
                !name.eq_ignore_ascii_case("content-type")
                    && !name.eq_ignore_ascii_case("content-length")
                    && !name.eq_ignore_ascii_case("content-encoding")
                    && !name.eq_ignore_ascii_case("set-cookie")
            });
        }
    }
    /// Attaches route CORS/CSP headers and optional CSRF cookie issuance/rotation.
    pub(super) fn attach_response_policies(
        &self,
        req: &PipelineRequest<'_>,
        route: Option<(&str, &RoutePolicy)>,
        output: &mut OperationOutput,
    ) -> Result<(), DomainError> {
        if let Some((_, policy)) = route {
            if let Some(ref cors) = policy.cors
                && let Some(origin) = req.headers().get("origin")
            {
                match cors.evaluate_origin_rules(req.method(), Some(origin), &[]) {
                    orion_security::CorsOutcome::Allowed { origin: validated, .. } => {
                        for (name, value) in cors.response_headers(&validated) {
                            output.metadata.insert(String::from(name), value);
                        }
                    }
                    _ if self.origin_allowed_by_predicate(origin) => {
                        for (name, value) in cors.response_headers(origin) {
                            output.metadata.insert(String::from(name), value);
                        }
                    }
                    _ => return Err(denied(ErrorKind::Forbidden)),
                }
            }
            if let Some(ref csp) = policy.csp {
                let rendered = if policy.csp_nonce {
                    req.ctx()
                        .extension::<super::csp_nonce::CspNonce>()
                        .map_or_else(|| csp.clone(), |nonce| orion_security::render_with_nonce(csp, &nonce.0))
                } else {
                    csp.clone()
                };
                output.metadata.insert(
                    String::from("content-security-policy"),
                    rendered,
                );
            }
            #[cfg(feature = "rest")]
            if let Some(ref notice) = policy.deprecation {
                for (name, value) in notice.headers() {
                    output.metadata.entry(name).or_insert(value);
                }
            }
        }
        if let Some(mode) = self.csrf_cookie_mode {
            self.apply_csrf_cookie(mode, req, route, output);
        }
        Ok(())
    }

    fn apply_csrf_cookie(
        &self,
        mode: CsrfCookieMode,
        req: &PipelineRequest<'_>,
        route: Option<(&str, &RoutePolicy)>,
        output: &mut OperationOutput,
    ) {
        let enforced = !matches!(
            route.map(|(_, policy)| policy.csrf),
            Some(CsrfEnforcement::Disabled)
        );
        if !enforced {
            return;
        }
        if self.csrf_cookie_mode.is_some() && self.csrf_signing_key.is_none() && !self.csrf_unsigned_opt_out {
            return;
        }
        let existing = csrf_cookie(req.headers());
        if let Some(key) = self.csrf_signing_key {
            let now_secs = crate::access_log::unix_ms_u64() / 1000;
            let valid_existing = existing
                .is_some_and(|tok| orion_security::verify_signed_csrf_token(&key, tok, now_secs));
            if valid_existing && is_safe_http_method(req.method()) {
                return;
            }
            let seq = CSRF_SEQ.fetch_add(1, Ordering::Relaxed);
            let now_ms = crate::access_log::unix_ms_u64();
            let nonce_mac = orion_crypto::hmac_sha256(&key, format!("{seq}|{now_ms}").as_bytes());
            let mut nonce = [0u8; 16];
            nonce.copy_from_slice(&nonce_mac[..16]);
            let exp = now_secs + self.csrf_token_ttl_secs;
            let token = orion_security::mint_signed_csrf_token(&key, &nonce, exp);
            if let Ok(cookie) = orion_security::issue_csrf_cookie_with_attrs(
                &token,
                mode,
                Some(self.csrf_token_ttl_secs),
                self.csrf_same_site,
            ) {
                match output.metadata.iter_mut().find(|(key, _)| key.eq_ignore_ascii_case("set-cookie")) {
                    Some((_, existing)) => { existing.push('\n'); existing.push_str(&cookie); }
                    None => { output.metadata.insert(String::from("set-cookie"), cookie); }
                }
                output.metadata.insert(String::from("x-csrf-token"), token);
            }
            return;
        }
        let needs_token = if is_safe_http_method(req.method()) {
            existing.is_none_or(|tok| tok.len() < 16 || orion_security::has_crlf_or_nul(tok))
        } else {
            true
        };
        if !needs_token {
            return;
        }
        let token = mint_csrf_token(existing);
        if let Ok(cookie) = orion_security::issue_csrf_cookie_with_attrs(&token, mode, None, self.csrf_same_site) {
            match output.metadata.iter_mut().find(|(key, _)| key.eq_ignore_ascii_case("set-cookie")) {
                Some((_, existing)) => {
                    existing.push('\n');
                    existing.push_str(&cookie);
                }
                None => {
                    output.metadata.insert(String::from("set-cookie"), cookie);
                }
            }
            output.metadata.entry(String::from("x-csrf-token")).or_insert(token);
        }
    }
}

fn weak_etag_for(payload: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = orion_crypto::sha256(payload);
    let mut out = String::with_capacity(67);
    out.push_str("W/\"");
    for byte in digest {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out.push('"');
    out
}

fn if_none_match_matches(header: &str, etag: &str) -> bool {
    let target = strip_weak_prefix(etag.trim());
    if target.is_empty() {
        return false;
    }
    for token in header.split(',') {
        let candidate = token.trim();
        if candidate == "*" || strip_weak_prefix(candidate) == target {
            return true;
        }
    }
    false
}

fn strip_weak_prefix(tag: &str) -> &str {
    tag.strip_prefix("W/")
        .or_else(|| tag.strip_prefix("w/"))
        .unwrap_or(tag)
}

#[cfg(test)]
mod tests {
    use super::*;
    use orion_contracts::{
        BoxFuture, CallContext, CancellationToken, CorrelationId, OperationCall, OperationInvoker,
        ProjectionRole, ReadConsistency, TenantScope, Uuid,
    };

    struct NoopInvoker;

    impl OperationInvoker for NoopInvoker {
        fn invoke<'a>(
            &'a self,
            _ctx: &'a CallContext,
            _call: OperationCall,
        ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
            Box::pin(async {
                Ok(OperationOutput {
                    status: 200,
                    payload: Vec::new(),
                    metadata: BTreeMap::new(),
                })
            })
        }
    }

    fn make_ctx() -> CallContext {
        CallContext::new(
            TenantScope::Global,
            CorrelationId::new(Uuid::from_bytes([7; 16])),
            CancellationToken::new(),
            ReadConsistency::Primary,
            ProjectionRole::Public,
        )
    }

    fn make_call(method: &str) -> OperationCall {
        OperationCall {
            operation: format!("{method} /items"),
            payload: Vec::new(),
            metadata: BTreeMap::new(),
        }
    }

    #[test]
    fn dynamic_etag_skips_event_stream_and_covers_query() {
        let mut pipeline = Pipeline::new();
        pipeline.dynamic_etag = true;
        let ctx = make_ctx();
        let headers = BTreeMap::new();
        let invoker = NoopInvoker;

        let sse_call = make_call("GET");
        let sse_req = PipelineRequest::new(&ctx, &sse_call, &invoker, &headers, "GET", "/items");
        let mut sse_out = OperationOutput {
            status: 200,
            payload: b"data: ping\n\n".to_vec(),
            metadata: BTreeMap::new(),
        };
        sse_out.metadata.insert(
            String::from("content-type"),
            String::from("text/event-stream; charset=utf-8"),
        );
        pipeline.apply_dynamic_etag(&sse_req, &mut sse_out);
        assert!(!sse_out.metadata.contains_key("etag"));

        let query_call = make_call("QUERY");
        let query_req = PipelineRequest::new(&ctx, &query_call, &invoker, &headers, "QUERY", "/items");
        let mut query_out = OperationOutput {
            status: 200,
            payload: b"{\"ok\":true}".to_vec(),
            metadata: BTreeMap::new(),
        };
        pipeline.apply_dynamic_etag(&query_req, &mut query_out);
        assert!(query_out.metadata.contains_key("etag"));

        let head_call = make_call("HEAD");
        let head_req = PipelineRequest::new(&ctx, &head_call, &invoker, &headers, "HEAD", "/items");
        let mut head_out = OperationOutput {
            status: 200,
            payload: Vec::new(),
            metadata: BTreeMap::new(),
        };
        pipeline.apply_dynamic_etag(&head_req, &mut head_out);
        assert!(!head_out.metadata.contains_key("etag"), "empty HEAD must not synthesize bogus ETag");
    }

    #[test]
    fn dynamic_etag_respects_existing_etag_and_strips_forbidden_304_headers() {
        let mut pipeline = Pipeline::new();
        pipeline.dynamic_etag = true;
        let ctx = make_ctx();
        let call = make_call("GET");
        let invoker = NoopInvoker;
        let mut headers = BTreeMap::new();
        headers.insert(String::from("if-none-match"), String::from("\"v42\""));
        let req = PipelineRequest::new(&ctx, &call, &invoker, &headers, "GET", "/items");

        let mut out = OperationOutput {
            status: 200,
            payload: b"payload".to_vec(),
            metadata: BTreeMap::new(),
        };
        out.metadata.insert(String::from("etag"), String::from("\"v42\""));
        out.metadata
            .insert(String::from("content-type"), String::from("application/json"));
        out.metadata
            .insert(String::from("content-length"), String::from("7"));
        out.metadata
            .insert(String::from("content-encoding"), String::from("gzip"));
        out.metadata
            .insert(String::from("set-cookie"), String::from("sid=1"));
        out.metadata
            .insert(String::from("cache-control"), String::from("max-age=60"));

        pipeline.apply_dynamic_etag(&req, &mut out);

        assert_eq!(out.status, 304);
        assert_eq!(out.payload.len(), 0);
        assert_eq!(out.metadata.get("etag").map(String::as_str), Some("\"v42\""));
        assert_eq!(
            out.metadata.get("cache-control").map(String::as_str),
            Some("max-age=60")
        );
        assert!(!out.metadata.contains_key("content-type"));
        assert!(!out.metadata.contains_key("content-length"));
        assert!(!out.metadata.contains_key("content-encoding"));
        assert!(!out.metadata.contains_key("set-cookie"));
    }
}
