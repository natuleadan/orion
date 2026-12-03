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
    /// Short-circuits CORS preflight requests carrying an `Origin` header.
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
        match req.headers().get("origin") {
            None => Err(denied(ErrorKind::MethodNotAllowed)),
            Some(origin) => match cors.evaluate_origin(origin) {
                Ok(validated) => {
                    let mut metadata = BTreeMap::new();
                    for (name, value) in cors.response_headers(validated) {
                        metadata.insert(String::from(name), value);
                    }
                    Ok(Some(OperationOutput {
                        status: 204,
                        payload: Vec::new(),
                        metadata,
                    }))
                }
                Err(_) => Err(denied(ErrorKind::Forbidden)),
            },
        }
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
                match cors.evaluate_origin(origin) {
                    Ok(validated) => {
                        for (name, value) in cors.response_headers(validated) {
                            output.metadata.insert(String::from(name), value);
                        }
                    }
                    Err(_) => return Err(denied(ErrorKind::Forbidden)),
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
