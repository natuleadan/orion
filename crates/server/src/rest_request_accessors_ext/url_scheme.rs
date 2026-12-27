//! Trusted scheme and absolute URL derivation for [`super::RestRequest`].

use orion_contracts::{DomainError, OperationOutput};

use super::RestRequest;
use super::super::split_operation;

impl RestRequest<'_> {
    /// Returns the request scheme from a trusted `x-forwarded-proto`
    /// (only when the server itself identified the peer).
    #[must_use]
    pub fn scheme(&self) -> Option<String> {
        if !self.peer_was_identified() {
            return None;
        }
        self.header("x-forwarded-proto")
            .map(|value| value.split(',').next().unwrap_or("").trim().to_ascii_lowercase())
            .filter(|value| value == "http" || value == "https")
    }

    /// Returns the full request URL (`scheme://host/path?query`), when a
    /// host is known; scheme defaults to `http` without trusted forwarding.
    #[must_use]
    pub fn absolute_request_url(&self) -> Option<String> {
        let host = self.host_header()?;
        let (_method, _path, _query) = split_operation(&self.call.operation);
        let target = self.call.operation.split_once(' ').map_or(self.call.operation.as_str(), |(_, rest)| rest);
        let scheme = self.scheme().unwrap_or_else(|| String::from("http"));
        Some(format!("{scheme}://{host}{target}"))
    }

    /// Alias of [`RestRequest::redirect_to_named_route`] under the
    /// older name.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when the name is unknown, a required
    /// value is missing, or the built target is unsafe.
    pub fn redirect_route(&self, name: &str, params: &[(&str, &str)]) -> Result<OperationOutput, DomainError> {
        self.redirect_to_named_route(name, params)
    }

    /// Alias of [`RestRequest::redirect_to_referrer`] under the older
    /// name.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when the chosen target is unsafe.
    pub fn redirect_back(&self, fallback: &str) -> Result<OperationOutput, DomainError> {
        self.redirect_to_referrer(fallback)
    }
}
