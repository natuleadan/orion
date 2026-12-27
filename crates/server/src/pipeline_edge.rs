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
    let mut host_headers = request
        .headers()
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("host"))
        .map(|(_, value)| value.as_str());
    let header_host = host_headers.next();
    if host_headers.next().is_some() {
        return Err(DomainError::from(orion_security::SecurityError::UntrustedHost));
    }
    if let Some(hosts) = allowed_hosts {
        if let (Some(req_host), Some(hdr_host)) = (request.host(), header_host) {
            let mismatch = match (
                orion_security::parse_host_authority(req_host),
                orion_security::parse_host_authority(hdr_host),
            ) {
                (Ok(a), Ok(b)) => a != b,
                _ => !req_host.eq_ignore_ascii_case(hdr_host),
            };
            if mismatch {
                return Err(DomainError::from(orion_security::SecurityError::UntrustedHost));
            }
        }
        if let Some(host) = request.host() {
            hosts.validate(host).map_err(DomainError::from)?;
        }
        if let Some(hdr_host) = header_host {
            hosts.validate(hdr_host).map_err(DomainError::from)?;
        }
    }
    let origin = request
        .headers()
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("origin"))
        .map(|(_, value)| value.as_str());
    if let (Some(origin), Some(allowed)) = (origin, allowed_origins)
        && !allowed.iter().any(|value| value.eq_ignore_ascii_case(origin))
    {
        return Err(DomainError::new(
            orion_contracts::ErrorKind::Forbidden,
            "EDGE_ORIGIN_FORBIDDEN",
            "origin is not allowed for this transport",
        ));
    }
    Ok(())
}
