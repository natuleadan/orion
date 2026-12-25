//! CSRF verification stage, run after authentication so the transport is
//! derived from the effective credential instead of header presence.

use orion_contracts::{DomainError, ErrorKind};
use orion_security::{AuthTransport, CsrfBody, CsrfContext};

use crate::route_policies::{CsrfEnforcement, RoutePolicy};

use super::{Pipeline, PipelineRequest};

impl Pipeline {
    /// Enforces double-submit CSRF (signed when a signing key is configured
    /// on this pipeline) plus the ambient origin layer, for
    /// cookie-transported mutations. Bearer/API-key authenticated requests
    /// are exempt because they do not ride ambient credentials; Basic is
    /// not bearer-like and keeps double-submit like cookie sessions.
    ///
    /// The scheme is not known at this layer, so the origin comparison is
    /// host-only unless a route policy later supplies scheme context; the
    /// token check (signed or unsigned double-submit) always applies.
    pub(super) fn apply_csrf_stage(
        &self,
        req: &PipelineRequest<'_>,
        route: Option<(&str, &RoutePolicy)>,
        identity: Option<&super::identity::AuthIdentity>,
    ) -> Result<(), DomainError> {
        let csrf = match route {
            Some((_, policy)) => policy.csrf,
            None => CsrfEnforcement::Enforce,
        };
        if matches!(csrf, CsrfEnforcement::Disabled) {
            return Ok(());
        }
        if self.csrf_cookie_mode.is_some()
            && self.csrf_signing_key.is_none()
            && !self.csrf_unsigned_opt_out
            && !super::response_policies::is_safe_http_method(req.method())
        {
            return Err(DomainError::new(ErrorKind::Forbidden, "CSRF_SIGNING_KEY_REQUIRED", "csrf signing key required"));
        }
        let headers = req.headers();
        let scheme_is = |expected: &str| {
            headers.get("authorization").is_some_and(|value| {
                value
                    .split_once(' ')
                    .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case(expected))
            })
        };
        let bearer_like = identity.is_some() && (scheme_is("bearer") || headers.contains_key("x-api-key"));
        let transport = if bearer_like && !scheme_is("basic") {
            AuthTransport::HeaderToken
        } else if headers.contains_key("cookie") {
            AuthTransport::Cookie
        } else {
            AuthTransport::HeaderToken
        };
        let content_type = headers.get("content-type").map(String::as_str);
        let body = if content_type.is_some_and(|ct| {
            ct.split(';')
                .next()
                .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("application/json"))
        }) {
            CsrfBody::Json
        } else {
            CsrfBody::Other
        };
        let trusted_owned: Vec<String> = route
            .and_then(|(_, policy)| policy.cors.as_ref())
            .map(|cors| cors.allowed_origins().to_vec())
            .unwrap_or_default();
        let trusted_refs: Vec<&str> = trusted_owned.iter().map(String::as_str).collect();
        let mut ctx = CsrfContext::new(req.method(), transport)
            .with_cookie_token(super::identity::csrf_cookie(headers))
            .with_header_token(headers.get("x-csrf-token").map(String::as_str))
            .with_body(body)
            .with_content_type(content_type)
            .with_origin(headers.get("origin").map(String::as_str))
            .with_referer(headers.get("referer").map(String::as_str))
            .with_sec_fetch_site(headers.get("sec-fetch-site").map(String::as_str))
            .with_host(req.host().unwrap_or(""))
            .with_trusted_origins(&trusted_refs)
            .with_now_unix(crate::access_log::unix_ms_u64() / 1000);
        if let Some(key) = self.csrf_signing_key {
            ctx = ctx.with_signing_key(key);
        }
        orion_security::verify_csrf_request(&ctx).map_err(|_verify| {
            DomainError::new(ErrorKind::Forbidden, "PIPELINE_DENIED", "request denied by policy")
        })
    }
}
