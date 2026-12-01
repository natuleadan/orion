//! HTTPS enforcement for the public HTTP listener.

use std::collections::BTreeMap;

use orion_contracts::{DomainError, ErrorKind};

use crate::http_probe::host_is_valid;
use crate::route_policies::{HttpsPolicy, RoutePolicies};

type HttpReply = (u16, Vec<u8>, BTreeMap<String, String>);

/// Emits the canonical `308` redirect when HTTPS is required and the host is valid.
///
/// # Errors
///
/// Returns [`DomainError`] (`InvalidInput`) when the `Host` header is unsafe.
#[cfg(feature = "rest")]
pub(crate) fn apply(request: &crate::http_server::HttpRequest, policies: &RoutePolicies) -> Option<Result<HttpReply, DomainError>> {
    if policies.https_policy != HttpsPolicy::Required {
        return None;
    }
    let host = request.headers.get("host").map(String::as_str)?;
    if !host_is_valid(host) {
        return Some(Err(DomainError::new(
            ErrorKind::InvalidInput,
            "FACADE_HOST_INVALID",
            "invalid host header",
        )));
    }
    let query = request.path.split_once('?').map_or("", |(_, query)| query);
    let (status, headers, body) = orion_transport_rest::https_redirect_response(
        host,
        &format!("{}{}", request.path, query),
    );
    let extra = headers.into_iter().collect();
    Some(Ok((status, body, extra)))
}

#[cfg(not(feature = "rest"))]
pub(crate) fn apply(
    _request: &crate::http_server::HttpRequest,
    _policies: &RoutePolicies,
) -> Option<Result<HttpReply, DomainError>> {
    None
}
