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
    /// Short-circuits CORS preflight requests (`Origin` + `Access-Control-Request-Method`).
    pub(super)fn handle_preflight(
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
        let orion_security::CorsOutcome::Allowed { origin: validated, .. } =
            cors.evaluate_origin_rules("OPTIONS", Some(origin), &[])
        else {
            return Err(denied(ErrorKind::Forbidden));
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
    /// Adds a weak validator over the payload when opted in, answering 304 on a match.
    pub(super) fn apply_dynamic_etag(&self, req: &PipelineRequest<'_>, output: &mut OperationOutput) {
        if !self.dynamic_etag || output.status != 200 || output.metadata.keys().any(|name| name.eq_ignore_ascii_case("etag")) {
            return;
        }
        if !req.method().eq_ignore_ascii_case("GET") && !req.method().eq_ignore_ascii_case("HEAD") {
            return;
        }
        let etag = weak_etag_for(&output.payload);
        let matched = req.headers().iter().find(|(name, _)| name.eq_ignore_ascii_case("if-none-match")).is_some_and(|(_, value)| if_none_match_matches(value, &etag));
        output.metadata.insert(String::from("etag"), etag);
        if matched {
            output.status = 304;
            output.payload.clear();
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

#[cfg(feature = "rest")]
fn if_none_match_matches(header: &str, etag: &str) -> bool {
    orion_transport_rest::router::etag_matches(Some(header), etag)
}

#[cfg(not(feature = "rest"))]
fn if_none_match_matches(_header: &str, _etag: &str) -> bool {
    false
}
