//! Response policies: CORS preflight short-circuit and egress headers.
//!
//! Pure policy helpers behind `Pipeline`; the child module shares the parent
//! root so the split stays under the repository module size.

use std::collections::BTreeMap;

use orion_contracts::{DomainError, ErrorKind, OperationOutput};

use super::stages::denied;
use super::{Pipeline, PipelineRequest};
use crate::route_policies::RoutePolicy;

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
        let mut metadata = BTreeMap::new();
        for (name, value) in cors.response_headers(&validated) {
            metadata.insert(String::from(name), value);
        }
        Ok(Some(OperationOutput {
            status: 204,
            payload: Vec::new(),
            metadata,
        }))
    }
    /// Attaches route CORS headers and the CSP header to a successful output.
    pub(super)fn attach_response_policies(
        req: &PipelineRequest<'_>,
        route: Option<(&str, &RoutePolicy)>,
        output: &mut OperationOutput,
    ) -> Result<(), DomainError> {
        let Some((_, policy)) = route else {
            return Ok(());
        };
        if let Some(ref cors) = policy.cors {
            if let Some(origin) = req.headers().get("origin") {
                match cors.evaluate_origin_rules(req.method(), Some(origin), &[]) {
                    orion_security::CorsOutcome::Allowed { origin: validated, .. } => {
                        for (name, value) in cors.response_headers(&validated) {
                            output.metadata.insert(String::from(name), value);
                        }
                    }
                    _ => return Err(denied(ErrorKind::Forbidden)),
                }
            }
        }
        if let Some(ref csp) = policy.csp {
            output.metadata.insert(
                String::from("content-security-policy"),
                csp.clone(),
            );
        }
        Ok(())
    }
}
