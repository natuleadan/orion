//! HTTPS enforcement for the public HTTP listener.

use std::collections::BTreeMap;

use orion_contracts::{DomainError, ErrorKind};
#[cfg(feature = "rest")]
use orion_transport_rest::redirect::RedirectTable;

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

/// Converts a validated declarative redirect into the listener reply shape.
#[cfg(feature = "rest")]
pub(crate) fn apply_table(path: &str, method: &str, table: &RedirectTable) -> Option<HttpReply> {
    let (status, headers, body) = table.response_for_method(path, method)?;
    Some((status, body, headers.into_iter().collect()))
}

#[cfg(not(feature = "rest"))]
pub(crate) fn apply(
    _request: &crate::http_server::HttpRequest,
    _policies: &RoutePolicies,
) -> Option<Result<HttpReply, DomainError>> {
    None
}

#[cfg(all(test, feature = "rest"))]
mod tests {
    use super::*;
    use orion_transport_rest::redirect::RedirectStatus;

    #[test]
    fn declarative_redirect_reply_uses_validated_target() {
        let mut table = RedirectTable::new();
        table.insert("/old", RedirectStatus::MovedPermanently, "/new").expect("safe target");
        let reply = apply_table("/old", "GET", &table).expect("redirect reply");
        assert_eq!(reply.0, 301, "301 status is preserved");
        assert_eq!(reply.2.get("Location").map(String::as_str), Some("/new"));
        assert!(apply_table("/unknown", "GET", &table).is_none());
    }

    #[test]
    fn declarative_redirect_rejects_open_redirect() {
        let mut table = RedirectTable::new();
        assert!(table.insert("/old", RedirectStatus::TemporaryRedirect, "//evil.example").is_err());
        assert!(apply_table("/old", "GET", &table).is_none(), "unsafe source stays unmapped");
    }
}
