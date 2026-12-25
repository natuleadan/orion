//! External authorization (`Check`) service surface.
//!
//! Implements the wire subset of the external-authorization
//! `Authorization/Check` RPC that this crate consumes and produces:
//! request decoding reads the HTTP request attributes (method, path,
//! host, scheme and the header map); response encoding emits the
//! gRPC status plus either the ok response (headers to add/remove)
//! or the denied response (HTTP status, headers, body). Unknown
//! protobuf fields are skipped on decode so newer peers remain
//! readable. The authorization decision itself is injected through
//! [`AuthorizationChecker`]; [`HeaderGateChecker`] is the bundled
//! header-presence policy.

use std::collections::BTreeMap;

use crate::status::GrpcStatus;
use crate::typed::GrpcService;

/// Fully-qualified ext-authz service name dispatched by path.
pub const EXT_AUTHZ_SERVICE_NAME: &str = "envoy.service.auth.v3.Authorization";
/// Method name of the authorization check RPC.
pub const EXT_AUTHZ_CHECK_METHOD: &str = "Check";
/// Full gRPC path of the authorization check RPC.
pub const EXT_AUTHZ_CHECK_PATH: &str = "/envoy.service.auth.v3.Authorization/Check";

/// HTTP request attributes consumed from a check request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExtAuthzHttpRequest {
    /// Request identifier (`id` field), empty when absent.
    pub id: String,
    /// HTTP method in upper case as sent by the peer.
    pub method: String,
    /// Request target including path and query, undecoded.
    pub path: String,
    /// `Host` / `:authority` value.
    pub host: String,
    /// URL scheme (`http`/`https`).
    pub scheme: String,
    /// Header map with lower-cased keys, in wire order.
    pub headers: Vec<(String, String)>,
}

impl ExtAuthzHttpRequest {
    /// Returns the first value for `name` (case-insensitive).
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
}

/// Authorization outcome encoded as a check response.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExtAuthzDecision {
    /// Allow the request; optionally mutate its headers.
    Allow {
        /// Headers to add to the downstream request.
        headers_to_add: Vec<(String, String)>,
        /// Header names to remove from the downstream request.
        headers_to_remove: Vec<String>,
    },
    /// Deny the request with an HTTP response and a gRPC status.
    Deny {
        /// gRPC status code (`7` permission denied by default).
        grpc_code: i32,
        /// Human-readable denial reason carried in the gRPC status.
        message: String,
        /// HTTP status returned to the client (for example `403`).
        http_status: u16,
        /// Optional response body sent to the client.
        body: String,
        /// Headers to add to the denial response.
        headers_to_add: Vec<(String, String)>,
    },
}

/// Injection point for the authorization decision.
pub trait AuthorizationChecker: Send + Sync {
    /// Decides one check request.
    fn check(&self, http: &ExtAuthzHttpRequest) -> ExtAuthzDecision;
}

/// One header that must be present (and match when values are listed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequiredHeader {
    /// Header name (compared case-insensitively).
    pub name: String,
    /// Accepted values; empty means any present value passes.
    pub allowed_values: Vec<String>,
}

impl RequiredHeader {
    /// Requires header `name` to be present with any value.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self { name: name.into(), allowed_values: Vec::new() }
    }

    /// Restricts the accepted values for this header.
    #[must_use]
    pub fn with_allowed_values(mut self, values: Vec<String>) -> Self {
        self.allowed_values = values;
        self
    }
}

/// Header-presence gate: every [`RequiredHeader`] must pass to allow.
#[derive(Debug, Clone)]
pub struct HeaderGateChecker {
    required: Vec<RequiredHeader>,
    allow_headers: Vec<(String, String)>,
    deny_http_status: u16,
    deny_body: String,
    deny_message: String,
}

impl Default for HeaderGateChecker {
    fn default() -> Self {
        Self {
            required: Vec::new(),
            allow_headers: Vec::new(),
            deny_http_status: 403,
            deny_body: String::from("forbidden by authorization policy"),
            deny_message: String::from("missing or invalid required header"),
        }
    }
}

impl HeaderGateChecker {
    /// Creates an empty gate (allows everything until requirements are added).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds one required header.
    #[must_use]
    pub fn with_required_header(mut self, required: RequiredHeader) -> Self {
        self.required.push(required);
        self
    }

    /// Adds a header attached to allowed responses.
    #[must_use]
    pub fn with_allow_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.allow_headers.push((name.into(), value.into()));
        self
    }

    /// Sets the HTTP status used for denials (default `403`).
    #[must_use]
    pub fn with_deny_http_status(mut self, status: u16) -> Self {
        self.deny_http_status = status;
        self
    }

    /// Sets the denial response body.
    #[must_use]
    pub fn with_deny_body(mut self, body: impl Into<String>) -> Self {
        self.deny_body = body.into();
        self
    }
}

impl AuthorizationChecker for HeaderGateChecker {
    fn check(&self, http: &ExtAuthzHttpRequest) -> ExtAuthzDecision {
        let satisfied = self.required.iter().all(|req| {
            http.header(&req.name).is_some_and(|value| req.allowed_values.is_empty() || req.allowed_values.iter().any(|a| a == value))
        });
        if satisfied {
            ExtAuthzDecision::Allow { headers_to_add: self.allow_headers.clone(), headers_to_remove: Vec::new() }
        } else {
            ExtAuthzDecision::Deny {
                grpc_code: 7,
                message: self.deny_message.clone(),
                http_status: self.deny_http_status,
                body: self.deny_body.clone(),
                headers_to_add: Vec::new(),
            }
        }
    }
}

/// `Authorization/Check` service delegating decisions to a checker.
#[derive(Debug, Clone)]
pub struct ExtAuthzService<C> {
    checker: C,
}

impl<C> ExtAuthzService<C> {
    /// Wraps `checker` as a servable authorization service.
    #[must_use]
    pub const fn new(checker: C) -> Self {
        Self { checker }
    }
}

impl<C: AuthorizationChecker> GrpcService for ExtAuthzService<C> {
    const SERVICE_NAME: &'static str = EXT_AUTHZ_SERVICE_NAME;

    fn methods(&self) -> &'static [&'static str] {
        &[EXT_AUTHZ_CHECK_METHOD]
    }

    fn handle(
        &self,
        method: &str,
        payload: &[u8],
        _metadata: &BTreeMap<String, String>,
    ) -> Result<Vec<u8>, GrpcStatus> {
        if method != EXT_AUTHZ_CHECK_METHOD {
            return Err(GrpcStatus::Unimplemented);
        }
        let http = decode_check_request(payload)?;
        Ok(encode_check_response(&self.checker.check(&http)))
    }
}

pub use crate::ext_authz_codec::{
    decode_check_request, decode_check_response, encode_check_request, encode_check_response,
};

#[cfg(test)]
mod tests {
    use super::{
        AuthorizationChecker, ExtAuthzDecision, ExtAuthzHttpRequest, ExtAuthzService, HeaderGateChecker,
        RequiredHeader, decode_check_request, decode_check_response, encode_check_request,
        encode_check_response,
    };
    use crate::typed::GrpcService;
    use std::collections::BTreeMap;

    fn sample_http() -> ExtAuthzHttpRequest {
        ExtAuthzHttpRequest {
            id: String::from("req-1"),
            method: String::from("GET"),
            path: String::from("/protected?ticket=abc"),
            host: String::from("localhost"),
            scheme: String::from("https"),
            headers: vec![
                (String::from("x-tenant-id"), String::from("t-1")),
                (String::from("authorization"), String::from("Bearer s3cret")),
            ],
        }
    }

    #[test]
    fn check_request_roundtrips_through_protobuf_subset() {
        let decoded = decode_check_request(&encode_check_request(&sample_http())).expect("decode");
        assert_eq!(decoded, sample_http(), "attributes survive the wire subset");
        assert_eq!(decoded.header("X-Tenant-Id"), Some("t-1"), "header lookup is case-insensitive");
    }

    #[test]
    fn header_gate_allows_with_required_and_denies_without() {
        let gate = HeaderGateChecker::new()
            .with_required_header(RequiredHeader::new("authorization").with_allowed_values(vec![String::from("Bearer s3cret")]))
            .with_allow_header("x-orion-authorized", "yes");
        let service = ExtAuthzService::new(gate);
        let allowed = service.handle("Check", &encode_check_request(&sample_http()), &BTreeMap::new()).expect("check");
        match decode_check_response(&allowed).expect("decode response") {
            ExtAuthzDecision::Allow { headers_to_add, .. } => {
                assert_eq!(headers_to_add, vec![(String::from("x-orion-authorized"), String::from("yes"))]);
            }
            other @ ExtAuthzDecision::Deny { .. } => panic!("expected allow, got {other:?}"),
        }
        let mut denied_http = sample_http();
        denied_http.headers.retain(|(k, _)| k != "authorization");
        let denied = service.handle("Check", &encode_check_request(&denied_http), &BTreeMap::new()).expect("check");
        match decode_check_response(&denied).expect("decode response") {
            ExtAuthzDecision::Deny { grpc_code, http_status, body, .. } => {
                assert_eq!(grpc_code, 7, "permission denied code");
                assert_eq!(http_status, 403, "denied http status");
                assert!(body.contains("forbidden"), "denied body carried: {body}");
            }
            other @ ExtAuthzDecision::Allow { .. } => panic!("expected deny, got {other:?}"),
        }
    }

    #[test]
    fn unknown_method_and_malformed_payloads_are_rejected() {
        let service = ExtAuthzService::new(HeaderGateChecker::new());
        assert!(service.handle("Nope", &[], &BTreeMap::new()).is_err(), "undeclared method refused");
        assert!(service.handle("Check", &[0xff, 0xff], &BTreeMap::new()).is_err(), "truncated varint refused");
        let decision = ExtAuthzDecision::Allow { headers_to_add: vec![(String::from("x-a"), String::from("b"))], headers_to_remove: vec![String::from("x-old")] };
        match decode_check_response(&encode_check_response(&decision)).expect("roundtrip") {
            ExtAuthzDecision::Allow { headers_to_add, headers_to_remove } => {
                assert_eq!(headers_to_add.len(), 1);
                assert_eq!(headers_to_remove, vec![String::from("x-old")]);
            }
            other @ ExtAuthzDecision::Deny { .. } => panic!("expected allow roundtrip, got {other:?}"),
        }
    }

    struct AllowAll;
    impl AuthorizationChecker for AllowAll {
        fn check(&self, _http: &ExtAuthzHttpRequest) -> ExtAuthzDecision {
            ExtAuthzDecision::Allow { headers_to_add: Vec::new(), headers_to_remove: Vec::new() }
        }
    }

    #[test]
    fn service_name_matches_envoy_path() {
        let service = ExtAuthzService::new(AllowAll);
        assert_eq!(service.methods(), &["Check"]);
        assert_eq!(crate::ext_authz::EXT_AUTHZ_CHECK_PATH, "/envoy.service.auth.v3.Authorization/Check");
    }
}
