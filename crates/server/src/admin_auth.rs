//! Opt-in access policy for the dedicated admin listener.

use std::net::SocketAddr;

use orion_contracts::{DomainError, ErrorKind};

use crate::http_server::HttpRequest;

/// Consumer-supplied guard evaluated for every admin request before dispatch.
///
/// Implementations verify credentials, peer policy, or any other condition
/// and return a typed `Unauthorized` or `Forbidden` error to reject.
pub trait AdminAuthorizer: Send + Sync {
    /// Authorizes one admin request.
    ///
    /// # Errors
    ///
    /// Returns a [`DomainError`] when the request must be rejected.
    fn authorize(&self, request: &HttpRequest) -> Result<(), DomainError>;
}

pub(crate) fn validate_admin_bind(addr: SocketAddr, authorizer: Option<&std::sync::Arc<dyn AdminAuthorizer>>) -> Result<(), DomainError> {
    if addr.ip().is_loopback() || authorizer.is_some() {
        Ok(())
    } else {
        Err(DomainError::new(
            ErrorKind::InvalidInput,
            "ADMIN_BIND_REQUIRES_AUTHORIZER",
            "non-loopback admin bind requires an explicit authorizer",
        ))
    }
}

pub(crate) fn authorize_admin(
    authorizer: Option<&std::sync::Arc<dyn AdminAuthorizer>>,
    request: &HttpRequest,
) -> Result<(), DomainError> {
    match authorizer {
        Some(policy) => policy.authorize(request),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    struct Bearer;

    impl AdminAuthorizer for Bearer {
        fn authorize(&self, request: &HttpRequest) -> Result<(), DomainError> {
            let ok = request
                .headers
                .get("authorization")
                .is_some_and(|value| value == "Bearer test-token");
            if ok {
                Ok(())
            } else {
                Err(DomainError::new(ErrorKind::Unauthorized, "ADMIN_TOKEN_REQUIRED", "admin token required"))
            }
        }
    }

    fn request(headers: &[(&str, &str)]) -> HttpRequest {
        HttpRequest {
            method: String::from("GET"),
            path: String::from("/metrics"),
            headers: headers.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect::<BTreeMap<_, _>>(),
            body: Vec::new(),
            is_http2: false,
        }
    }

    #[test]
    fn non_loopback_bind_requires_authorizer_and_guard_rejects_anonymous() {
        let public: SocketAddr = "0.0.0.0:9000".parse().expect("addr");
        let loopback: SocketAddr = "127.0.0.1:9000".parse().expect("addr");
        let v6: SocketAddr = "[::]:9000".parse().expect("addr");
        assert_eq!(validate_admin_bind(public, None).expect_err("denied").code(), "ADMIN_BIND_REQUIRES_AUTHORIZER");
        assert_eq!(validate_admin_bind(v6, None).expect_err("denied v6").code(), "ADMIN_BIND_REQUIRES_AUTHORIZER");
        let bind_guard: std::sync::Arc<dyn AdminAuthorizer> = std::sync::Arc::new(Bearer);
        assert!(validate_admin_bind(public, Some(&bind_guard)).is_ok());
        assert!(validate_admin_bind(loopback, None).is_ok());

        let guard: std::sync::Arc<dyn AdminAuthorizer> = std::sync::Arc::new(Bearer);
        let anonymous = request(&[]);
        assert_eq!(authorize_admin(Some(&guard), &anonymous).expect_err("anonymous").kind(), ErrorKind::Unauthorized);
        let authed = request(&[("authorization", "Bearer test-token")]);
        assert!(authorize_admin(Some(&guard), &authed).is_ok());
        assert!(authorize_admin(None, &anonymous).is_ok());
    }
}
