//! Per-route API version enforcement before preflight and guards.

#[cfg(feature = "rest")]
use orion_contracts::{DomainError, ErrorKind};

#[cfg(feature = "rest")]
use super::PipelineRequest;
#[cfg(feature = "rest")]
use crate::route_policies::RoutePolicy;

/// Checks a route's required API version using header > media type > path.
///
/// # Errors
///
/// Returns a `404` [`DomainError`] with code `ROUTE_VERSION_MISMATCH` when
/// the route requires a version and the request does not resolve to it.
#[cfg(feature = "rest")]
pub(super) fn check_route_version(
    req: &PipelineRequest<'_>,
    route: Option<&RoutePolicy>,
) -> Result<(), DomainError> {
    let Some(required) = route.and_then(|policy| policy.required_version) else {
        return Ok(());
    };
    let header = req.headers().get("accept-version").map(String::as_str);
    let media = req
        .headers()
        .get("accept")
        .or_else(|| req.headers().get("content-type"))
        .map(String::as_str);
    let resolved = orion_transport_rest::VersionStrategy::resolve(header, req.path(), media);
    if resolved == Some(required) {
        Ok(())
    } else {
        Err(DomainError::new(
            ErrorKind::NotFound,
            "ROUTE_VERSION_MISMATCH",
            "route requires a different api version",
        ))
    }
}
