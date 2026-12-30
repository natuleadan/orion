//! Pipeline builder setters that only stamp configuration fields.

use std::sync::Arc;

use super::{Pipeline, PipelineRequest};

impl Pipeline {
    /// Enables opt-in CSRF double-submit cookie issuance on safe requests and rotation on mutations.
    #[must_use]
    pub const fn with_csrf_cookie_issuance(mut self, mode: orion_security::CsrfCookieMode) -> Self { self.csrf_cookie_mode = Some(mode); self }

    /// Installs the CSRF signing key: enables signed expiring tokens.
    #[must_use]
    pub const fn with_csrf_signing_key(mut self, key: [u8; 32]) -> Self { self.csrf_signing_key = Some(key); self }

    /// Opts out of signed CSRF tokens explicitly at pipeline level.
    #[must_use]
    pub const fn with_unsigned_csrf_tokens(mut self) -> Self { self.csrf_unsigned_opt_out = true; self }

    /// Sets the signed CSRF token lifetime in seconds (default 1800).
    #[must_use]
    pub const fn with_csrf_token_ttl(mut self, ttl_secs: u64) -> Self { self.csrf_token_ttl_secs = ttl_secs; self }

    /// Sets the `SameSite` attribute for issued CSRF cookies (default `Strict`).
    #[must_use]
    pub const fn with_csrf_cookie_same_site(mut self, same_site: orion_security::CsrfSameSite) -> Self { self.csrf_same_site = same_site; self }
    /// Records RED outcome counters at the `invoke` exit (opt-in).
    ///
    /// Off by default so the hot path pays no counter updates unless a
    /// metrics consumer wants them; the application builder enables this
    /// when a metrics surface is configured. Direct `Pipeline` users
    /// (and custom factories that never call this) previously recorded
    /// outcomes unconditionally and must now opt in explicitly.
    #[must_use]
    pub const fn with_outcome_metrics(mut self) -> Self { self.outcome_metrics = true; self }
    /// Returns whether RED outcome recording is enabled for this pipeline.
    #[cfg(test)]
    #[must_use]
    pub(crate) const fn outcome_metrics_enabled(&self) -> bool { self.outcome_metrics }
    /// Enables weak dynamic `ETag` on 200 GET/HEAD without one; matching `If-None-Match` answers 304.
    #[must_use]
    pub const fn with_dynamic_etag(mut self) -> Self { self.dynamic_etag = true; self }
    /// Attaches request-scoped providers resolved once per call correlation.
    #[must_use]
    pub fn with_request_scope(mut self, registry: Arc<crate::scoped_providers::ScopedProviderRegistry>) -> Self { self.request_scope = Some(registry); self }
    /// Installs an opt-in [`crate::durable_scope::DurableScopeStrategy`] resolving `(DurableScopeId, payload)` per request.
    #[must_use]
    pub fn with_durable_scope_strategy(mut self, strategy: Arc<dyn crate::durable_scope::DurableScopeStrategy>) -> Self { self.durable_scope_strategy = Some(strategy); self }
    pub(crate) fn with_request_scope_opt(mut self, registry: Option<Arc<crate::scoped_providers::ScopedProviderRegistry>>) -> Self { if let Some(registry) = registry { self.request_scope = Some(registry); } self }
    /// Installs a consumer rate-limit key resolver for this pipeline.
    #[must_use]
    pub fn with_rate_key_resolver(mut self, resolver: impl Fn(&orion_contracts::CallContext, &std::collections::BTreeMap<String, String>) -> Option<String> + Send + Sync + 'static) -> Self { self.rate_key_resolver = Some(Arc::new(resolver)); self }
    /// Installs a consumer rate-limit key resolver receiving `(ctx, headers, path)`.
    #[must_use]
    pub fn with_rate_key_path_resolver(mut self, resolver: impl Fn(&orion_contracts::CallContext, &std::collections::BTreeMap<String, String>, &str) -> Option<String> + Send + Sync + 'static) -> Self { self.rate_key_path_resolver = Some(Arc::new(resolver)); self }
    /// Registers an interceptor scoped to request paths matching `prefix`.
    #[must_use]
    pub fn with_route_interceptor(mut self, prefix: impl Into<String>, interceptor: Arc<dyn crate::interceptor::InvocationInterceptor>) -> Self { self.register_participant(super::Participant::RouteInterceptor { prefix: prefix.into(), interceptor }); self }

    /// Skips interceptor chains for requests matching no route
    /// (CORS preflight exempt); the handler still produces the
    /// unmatched response. Default off.
    #[must_use]
    pub const fn with_bypass_unmatched_requests(mut self) -> Self { self.bypass_unmatched_requests = super::BypassUnmatchedRequests::On; self }
    pub(crate) fn with_subject_slot(mut self, slot: Option<Arc<std::sync::Mutex<Option<String>>>>) -> Self { self.subject_slot = slot; self }
    pub(crate) fn with_query_credential_slot(mut self, slot: Option<Arc<std::sync::atomic::AtomicBool>>) -> Self { self.query_credential_slot = slot; self }
}

impl Pipeline {
    /// Sets panic reporting for the boundary (default `Silent`).
    #[must_use]
    pub fn with_panic_reporting(mut self, reporting: super::PanicReporting) -> Self {
        self.panic_reporting = reporting;
        self
    }

    pub(super) fn panic_sink(&self) -> Option<&Arc<dyn orion_contracts::LogSink>> {
        match &self.panic_reporting {
            super::PanicReporting::LogToSink(sink) => Some(sink),
            super::PanicReporting::Silent => None,
        }
    }
}

impl Pipeline {
    /// Adds a typed bypass rule: for paths under the rule prefix
    /// (segment-boundary match on the canonical path), the listed
    /// protections are skipped. Skipping `Authn` alone does not skip
    /// CSRF; include `SkipStage::Csrf` explicitly for that.
    #[must_use]
    pub fn with_skip_rule(mut self, rule: orion_runtime::SkipRule) -> Self {
        if rule.prefix().starts_with('/') {
            self.skip_rules.push(rule);
        }
        self
    }
}

impl Pipeline {
    /// Sets the 401 challenge mode evaluated during authentication.
    #[must_use]
    pub fn with_auth_challenge_mode(mut self, mode: crate::route_policies::AuthChallengeMode) -> Self {
        self.auth_challenge_mode = mode;
        self
    }
}

/// Whether an interceptor prefix applies to `path`: each prefix
/// piece must equal the piece at the same position, treating
/// `:param` pieces as wildcards for one piece. `/api` therefore
/// does not match `/apiv1`.
pub(super) fn route_prefix_matches(prefix: &str, path: &str) -> bool {
    let prefix_segments: Vec<&str> = prefix.trim_matches('/').split('/').filter(|seg| !seg.is_empty()).collect();
    let path_segments: Vec<&str> = path.trim_matches('/').split('/').filter(|seg| !seg.is_empty()).collect();
    prefix_segments.len() <= path_segments.len()
        && prefix_segments
            .iter()
            .zip(path_segments.iter())
            .all(|(want, got)| want.starts_with(':') || want == got)
}

/// Whether the request is a CORS preflight (`OPTIONS` with `Origin`
/// and `Access-Control-Request-Method`); preflight stays exempt
/// from unmatched-route interceptor skipping.
impl Pipeline {
    /// Whether interceptor chains are skipped for this request:
    /// opt-in on, not CORS preflight, and no route matches.
    /// Returns `(has_route_match, combined)` where `combined`
    /// merges global interceptors with route-prefix matches.
    pub(super) fn active_route_interceptors(&self, req: &PipelineRequest<'_>) -> (bool, Vec<Arc<dyn crate::interceptor::InvocationInterceptor>>) {
        let route_interceptors = self.participant_route_interceptors();
        let has_route_match = route_interceptors.iter().any(|(prefix, _)| super::builders_impl::route_prefix_matches(prefix, req.path()));
        let combined = if has_route_match {
            let mut merged = self.participant_interceptors();
            for (prefix, interceptor) in &route_interceptors {
                if super::builders_impl::route_prefix_matches(prefix, req.path()) {
                    merged.push(Arc::clone(interceptor));
                }
            }
            merged
        } else {
            Vec::new()
        };
        (has_route_match, combined)
    }

    pub(super) fn unmatched_skip(&self, req: &PipelineRequest<'_>) -> bool {
        self.bypass_unmatched_requests == super::BypassUnmatchedRequests::On
            && !is_cors_preflight(req.method(), req.headers())
            && !req.invoker().route_matches(req.method(), req.path())
    }
}

fn is_cors_preflight(method: &str, headers: &std::collections::BTreeMap<String, String>) -> bool {
    method.eq_ignore_ascii_case("OPTIONS")
        && headers.keys().any(|name| name.eq_ignore_ascii_case("origin"))
        && headers.keys().any(|name| name.eq_ignore_ascii_case("access-control-request-method"))
}


#[cfg(test)]
mod query_credential_slot_tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use orion_contracts::{BoxFuture, CallContext, CancellationToken, CorrelationId, DomainError, OperationCall, OperationInvoker, OperationOutput, ProjectionRole, ReadConsistency, TenantScope, Uuid};

    use super::super::{AuthHook, AuthIdentity, CredentialTransport, Pipeline, PipelineRequest};

    struct Echo;
    impl OperationInvoker for Echo {
        fn invoke<'a>(&'a self, _ctx: &'a CallContext, _call: OperationCall) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
            Box::pin(async move { Ok(OperationOutput { status: 200, payload: Vec::new(), metadata: BTreeMap::new() }) })
        }
    }

    struct TransportHook(CredentialTransport);
    impl AuthHook for TransportHook {
        fn authenticate(&self, _headers: &BTreeMap<String, String>) -> Result<Option<String>, DomainError> {
            Ok(None)
        }
        fn authenticate_identity(&self, _headers: &BTreeMap<String, String>) -> Result<Option<AuthIdentity>, DomainError> {
            Ok(Some(AuthIdentity::new("subject-1").with_transport(self.0)))
        }
    }

    #[tokio::test]
    async fn query_transport_fires_slot_header_transport_does_not() {
        let ctx = CallContext::new(TenantScope::Global, CorrelationId::new(Uuid::from_bytes([5; 16])), CancellationToken::new(), ReadConsistency::Primary, ProjectionRole::Authenticated);
        let call = OperationCall { operation: String::from("probe.run"), payload: Vec::new(), metadata: BTreeMap::new() };
        for (transport, expect_fired) in [(CredentialTransport::QueryTicket, true), (CredentialTransport::Header, false), (CredentialTransport::Cookie, false)] {
            let slot = Arc::new(AtomicBool::new(false));
            let mut pipeline = Pipeline::new().with_auth(Box::new(TransportHook(transport))).with_query_credential_slot(Some(Arc::clone(&slot)));
            let headers = BTreeMap::new();
            let req = PipelineRequest::new(&ctx, &call, &Echo, &headers, "GET", "/probe");
            let output = pipeline.invoke(req).await.expect("invoke succeeds");
            assert_eq!(output.status, 200);
            assert_eq!(slot.load(Ordering::SeqCst), expect_fired, "transport {transport:?} fired={expect_fired}");
        }
    }
}
