//! Real AuthN/AuthZ adapters exercised through the pipeline.

use std::collections::BTreeMap;

use orion_auth::{AsymmetricSignatureVerifier, AuthRouter, CredentialSource, RoleHierarchy};
use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, CorrelationId, DomainError, ErrorKind, OperationCall,
    OperationInvoker, OperationOutput, ProjectionRole, ReadConsistency, TenantScope, Uuid,
};
use orion_facade::{AuthHook, RouteGuard, Pipeline, PipelineRequest, RoleRouteGuard, RouterAuthHook};

#[derive(Debug)]
struct EchoInvoker;

impl OperationInvoker for EchoInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            Ok(OperationOutput {
                status: 200,
                payload: call.payload,
                metadata: BTreeMap::new(),
            })
        })
    }
}

fn router() -> AuthRouter {
    let mut auth = AuthRouter::new(vec![CredentialSource::ApiKey]);
    auth.add_api_key("sk-valid", "admin").expect("api key");
    auth
}

fn roles() -> RoleHierarchy {
    let mut hierarchy = RoleHierarchy::new();
    hierarchy.grant("admin", "orders.create");
    hierarchy
}

fn run<F>(f: F)
where
    F: std::future::Future<Output = ()>,
{
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(f);
}

#[test]
fn router_hook_resolves_valid_api_key() {
    let hook = RouterAuthHook::new(router());
    let headers = BTreeMap::from([(String::from("x-api-key"), String::from("sk-valid"))]);
    assert_eq!(hook.authenticate(&headers).expect("authenticated").as_deref(), Some("admin"));
}

#[test]
fn router_hook_rejects_invalid_api_key() {
    let hook = RouterAuthHook::new(router());
    let headers = BTreeMap::from([(String::from("x-api-key"), String::from("sk-wrong"))]);
    let err = hook.authenticate(&headers).expect_err("rejected");
    assert_eq!(err.kind(), ErrorKind::Unauthorized);
}

#[test]
fn router_hook_treats_absent_credentials_as_public() {
    let hook = RouterAuthHook::new(router());
    assert_eq!(hook.authenticate(&BTreeMap::new()).expect("public"), None);
}

#[test]
fn role_hook_enforces_grants() {
    let guard = RoleRouteGuard::new(roles());
    assert!(guard.authorize(Some("admin"), "orders.create").is_ok());
    let err = guard.authorize(Some("viewer"), "orders.create").expect_err("denied");
    assert_eq!(err.kind(), ErrorKind::Forbidden);
    let err = guard.authorize(None, "orders.create").expect_err("unauthenticated");
    assert_eq!(err.kind(), ErrorKind::Unauthorized);
}

#[test]
fn real_hooks_drive_the_pipeline() {
    run(async {
        let ctx = CallContext::new(
            TenantScope::Global,
            CorrelationId::new(Uuid::from_bytes([3; 16])),
            CancellationToken::new(),
            ReadConsistency::Primary,
            ProjectionRole::Authenticated,
        );
        let call = OperationCall {
            operation: String::from("orders.create"),
            payload: b"ok".to_vec(),
            metadata: BTreeMap::new(),
        };
        let invoker = EchoInvoker;
        let headers = BTreeMap::from([(String::from("x-api-key"), String::from("sk-valid"))]);
        let mut pipeline = Pipeline::new()
            .with_auth(Box::new(RouterAuthHook::new(router())))
            .with_guard(Box::new(RoleRouteGuard::new(roles())));
        let request = PipelineRequest::new(&ctx, &call, &invoker, &headers, "POST", "/orders");
        let output = pipeline.invoke(request).await.expect("authorized");
        assert_eq!(output.payload, b"ok");

        let empty = BTreeMap::new();
        let denied = PipelineRequest::new(&ctx, &call, &invoker, &empty, "POST", "/orders");
        let err = pipeline.invoke(denied).await.expect_err("no credentials");
        assert_eq!(err.kind(), ErrorKind::Unauthorized);
    });
}

struct StubAsymmetric {
    ok_for: Vec<u8>,
}

impl orion_auth::AsymmetricSignatureVerifier for StubAsymmetric {
    fn verify_asymmetric(&self, _key_id: &str, payload: &[u8], signature: &[u8]) -> Result<(), orion_auth::AccessFailure> {
        if signature == self.ok_for.as_slice() && !payload.is_empty() {
            Ok(())
        } else {
            Err(orion_auth::AccessFailure::SignatureMismatch)
        }
    }
}

struct AsymmetricHook {
    verifier: StubAsymmetric,
}

impl AuthHook for AsymmetricHook {
    fn authenticate(&self, headers: &BTreeMap<String, String>) -> Result<Option<String>, orion_contracts::DomainError> {
        let Some(sig_hex) = headers.get("x-asym-sig") else {
            return Ok(None);
        };
        let payload: &[u8] = headers.get("x-asym-msg").map_or(b"", String::as_bytes);
        let mut sig = vec![0u8; sig_hex.len() / 2];
        for (i, pair) in sig_hex.as_bytes().chunks_exact(2).enumerate() {
            let hi = u8::from_str_radix(core::str::from_utf8(&pair[0..1]).unwrap_or("0"), 16).unwrap_or(0);
            let lo = u8::from_str_radix(core::str::from_utf8(&pair[1..2]).unwrap_or("0"), 16).unwrap_or(0);
            if i < sig.len() {
                sig[i] = (hi << 4) | lo;
            }
        }
        self.verifier.verify_asymmetric("ed-1", payload, &sig).map(|()| Some(String::from("asym-user"))).map_err(orion_contracts::DomainError::from)
    }
}

#[test]
fn asymmetric_verifier_wires_through_auth_hook_and_peer_policy() {
    use orion_facade::UdsPeerPolicy;
    let hook = AsymmetricHook { verifier: StubAsymmetric { ok_for: vec![0xABu8; 32] } };
    let good = BTreeMap::from([
        (String::from("x-asym-sig"), "ab".repeat(32)),
        (String::from("x-asym-msg"), String::from("hello")),
    ]);
    assert_eq!(hook.authenticate(&good).expect("auth").as_deref(), Some("asym-user"));
    let bad = BTreeMap::from([(String::from("x-asym-sig"), String::from("00"))]);
    assert!(hook.authenticate(&bad).is_err());
    let policy = UdsPeerPolicy::new([1000], [1000]);
    assert!(policy.authorize(&orion_contracts::PeerCredentials { uid: 1000, gid: 1000, pid: None }).is_ok());
    assert!(policy.authorize(&orion_contracts::PeerCredentials { uid: 9999, gid: 9998, pid: None }).is_err());
}
