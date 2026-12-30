//! Pluggable request-id generator and policy-aware ingress normalization.

use std::sync::Arc;

use crate::http_server::HttpRequest;
use crate::request_hooks::{mint_request_id, strict_valid_request_id};
use crate::route_policies::{RequestIdMode, RoutePolicies};

/// Pluggable request-id generator factory (opt-in; output is strictly validated at ingress).
#[derive(Clone)]
pub struct RequestIdGenerator(Arc<dyn Fn() -> String + Send + Sync>);

impl RequestIdGenerator {
    /// Wraps a thread-safe request-id generator closure.
    #[must_use]
    pub fn new<F>(generator: F) -> Self
    where
        F: Fn() -> String + Send + Sync + 'static,
    {
        Self(Arc::new(generator))
    }

    /// Generates one candidate request id.
    #[must_use]
    pub fn generate(&self) -> String {
        (self.0)()
    }
}

impl core::fmt::Debug for RequestIdGenerator {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RequestIdGenerator").finish_non_exhaustive()
    }
}

/// Normalizes the request id honoring optional custom header name and generator factory.
pub fn normalize_request_id_with_policy(
    request: &mut HttpRequest,
    policies: &RoutePolicies,
) -> String {
    let header_name = policies
        .request_id_header
        .as_deref()
        .unwrap_or("x-request-id");
    let mint = || -> String {
        if let Some(generator) = &policies.request_id_generator {
            let candidate = generator.generate();
            if let Some(valid) = strict_valid_request_id(&candidate) {
                return String::from(valid);
            }
        }
        mint_request_id()
    };
    match policies.request_id_mode {
        RequestIdMode::HonorClient => request
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(header_name))
            .and_then(|(_, v)| v.split_whitespace().next())
            .map(orion_security::HeaderSanitize::sanitize_component)
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| {
                if policies.request_id_generator.is_some() {
                    mint()
                } else {
                    crate::request_hooks::request_id_from(request)
                }
            }),
        RequestIdMode::Strict => {
            let effective = request
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(header_name))
                .and_then(|(_, value)| strict_valid_request_id(value))
                .map_or_else(mint, String::from);
            request
                .headers
                .insert(header_name.to_ascii_lowercase(), effective.clone());
            effective
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{RequestIdGenerator, normalize_request_id_with_policy};
    use crate::http_server::HttpRequest;
    use crate::route_policies::{RequestIdMode, RoutePolicies};
    use std::collections::BTreeMap;

    #[test]
    fn custom_header_and_generator_are_sanitized_and_enforced() {
        let policies = RoutePolicies::new()
            .with_request_id_mode(RequestIdMode::Strict)
            .with_request_id_header("X-Correlation-ID")
            .with_request_id_generator(RequestIdGenerator::new(|| String::from("req_custom_42")));

        let mut req = HttpRequest {
            method: String::from("GET"),
            path: String::from("/"),
            headers: BTreeMap::new(),
            body: Vec::new(),
            is_http2: false,
        };
        let id = normalize_request_id_with_policy(&mut req, &policies);
        assert_eq!(id, "req_custom_42");
        assert_eq!(req.headers.get("x-correlation-id").map(String::as_str), Some("req_custom_42"));
    }
}
