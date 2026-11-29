//! Inbound edge validation shared by transport profiles.

use orion_contracts::DomainError;
use orion_security::{AllowedHosts, reject_bidi, reject_crlf};

use crate::pipeline_request::PipelineRequest;

/// Validates header bytes, `Host` and `Origin` before any other stage.
///
/// # Errors
///
/// Returns [`DomainError`] on CRLF, bidi controls, untrusted hosts or origins.
pub fn validate_edge(
    request: &PipelineRequest<'_>,
    allowed_hosts: Option<&AllowedHosts>,
    allowed_origins: Option<&[String]>,
) -> Result<(), DomainError> {
    for (name, value) in request.headers() {
        reject_crlf(name).map_err(DomainError::from)?;
        reject_crlf(value).map_err(DomainError::from)?;
        reject_bidi(name).map_err(DomainError::from)?;
        reject_bidi(value).map_err(DomainError::from)?;
    }
    if let (Some(host), Some(hosts)) = (request.host(), allowed_hosts) {
        hosts.validate(host).map_err(DomainError::from)?;
    }
    let origin = request
        .headers()
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("origin"))
        .map(|(_, value)| value.as_str());
    if let (Some(origin), Some(allowed)) = (origin, allowed_origins) {
        if !allowed.iter().any(|value| value.eq_ignore_ascii_case(origin)) {
            return Err(DomainError::new(
                orion_contracts::ErrorKind::Forbidden,
                "EDGE_ORIGIN_FORBIDDEN",
                "origin is not allowed for this transport",
            ));
        }
    }
    Ok(())
}
