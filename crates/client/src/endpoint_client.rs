//! Typed [`orion_contracts::EndpointContract`] request builder over `orion-security` SSRF policy.

use orion_contracts::endpoint::{EndpointContract, EndpointMethod, format_endpoint_path};
use orion_contracts::DomainError;
use orion_security::ssrf::SsrfPolicy;

use crate::request_descriptor::{OutboundVerb, RequestDescriptor};

/// Maps a neutral [`EndpointMethod`] to an outbound client [`OutboundVerb`].
#[must_use]
pub const fn verb_for_endpoint(method: EndpointMethod) -> OutboundVerb {
    match method {
        EndpointMethod::Post => OutboundVerb::Post,
        EndpointMethod::Put => OutboundVerb::Put,
        EndpointMethod::Patch => OutboundVerb::Patch,
        EndpointMethod::Delete => OutboundVerb::Delete,
        EndpointMethod::Head => OutboundVerb::Head,
        EndpointMethod::Options => OutboundVerb::Options,
        EndpointMethod::Query => OutboundVerb::Query,
        // `EndpointMethod::Get` and any future `#[non_exhaustive]` variant.
        _ => OutboundVerb::Get,
    }
}

/// Builds a validated [`RequestDescriptor`] from a compile-time [`EndpointContract`],
/// enforcing `policy` (SSRF allowlist/private-IP blocking) before any network I/O.
///
/// # Errors
///
/// Returns [`DomainError`] if the interpolated URL violates `policy` or URL syntax.
pub fn endpoint_request_descriptor<E: EndpointContract>(
    base_url: &str,
    path_params: &[(&str, &str)],
    json_body: Option<String>,
    policy: &SsrfPolicy,
) -> Result<RequestDescriptor, DomainError> {
    if base_url.contains('?') || base_url.contains('#') {
        return Err(DomainError::new(
            orion_contracts::ErrorKind::InvalidInput,
            "ENDPOINT_BASE_URL_INVALID",
            "endpoint base_url must not contain query or fragment",
        ));
    }
    let base = base_url.trim_end_matches('/');
    let path = format_endpoint_path(E::PATH, path_params);
    if !path.starts_with('/') {
        return Err(DomainError::new(
            orion_contracts::ErrorKind::InvalidInput,
            "ENDPOINT_PATH_INVALID",
            "endpoint path must start with '/'",
        ));
    }
    let full_url = format!("{base}{path}");
    policy.validate_url(&full_url).map_err(DomainError::from)?;
    let mut desc = RequestDescriptor::new(verb_for_endpoint(E::METHOD), full_url);
    if let Some(body) = json_body {
        desc = desc
            .header("content-type", E::CONTENT_TYPE)
            .json_body(body);
    }
    Ok(desc)
}

#[cfg(test)]
mod tests {
    use super::endpoint_request_descriptor;
    use crate::request_descriptor::{OutboundVerb, RequestDescriptor};
    use orion_contracts::endpoint::{EndpointContract, EndpointMethod};
    use orion_security::ssrf::SsrfPolicy;

    struct GetItem;
    impl EndpointContract for GetItem {
        const METHOD: EndpointMethod = EndpointMethod::Get;
        const PATH: &'static str = "/v1/items/:id";
        type Request = ();
        type Response = ();
    }

    #[test]
    fn builds_typed_endpoint_descriptor_and_enforces_ssrf() {
        let policy = SsrfPolicy::default();
        let ok = endpoint_request_descriptor::<GetItem>(
            "https://api.example.com",
            &[("id", "42")],
            None,
            &policy,
        )
        .expect("public https endpoint allowed");
        assert_eq!(ok, RequestDescriptor::new(OutboundVerb::Get, "https://api.example.com/v1/items/42"));

        let blocked = endpoint_request_descriptor::<GetItem>(
            "http://127.0.0.1:8080",
            &[("id", "42")],
            None,
            &policy,
        );
        assert!(blocked.is_err(), "loopback blocked by SsrfPolicy");
    }
}
