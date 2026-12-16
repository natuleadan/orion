//! Real AuthN/AuthZ adapters exercised through the pipeline.

use std::collections::BTreeMap;

use std::time::{SystemTime, UNIX_EPOCH};

use orion_auth::{
    AsymmetricSignatureVerifier, AuthRouter, CredentialSource, RoleHierarchy, TokenClaims,
    TokenIssuer,
};
use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, CorrelationId, DomainError, ErrorKind,
    FieldDescriptor, OperationCall, OperationInvoker, OperationOutput, Presence, PrimitiveKind,
    ProjectionRole, ReadConsistency, SchemaDescriptor, SchemaNode, Sensitivity, TenantScope,
    UnknownFieldsPolicy, Uuid,
};
use orion_facade::{
    AuthHook, RouteGuard, Pipeline, PipelineRequest, RoleRouteGuard, RoutePolicy, RouteTable,
    RouterAuthHook,
};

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
    auth.add_api_key_with_claims("sk-valid", "user-42", None, vec![String::from("admin")])
        .expect("api key");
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
    assert_eq!(hook.authenticate(&headers).expect("authenticated").as_deref(), Some("user-42"));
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
    let guard = RoleRouteGuard::new(roles()).with_subject_roles("user-42", vec![String::from("admin")]);
    assert!(guard.authorize(Some("user-42"), "orders.create").is_ok());
    let ctx_with_role = CallContext::new(
        TenantScope::Global,
        CorrelationId::default(),
        CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Admin,
    )
    .with_authenticated_roles(vec![String::from("admin")]);
    assert!(guard.authorize_ctx(&ctx_with_role, Some("user-99"), "orders.create").is_ok());
    let spoofed = guard.authorize(Some("admin"), "orders.create").expect_err("subject name is not a role");
    assert_eq!(spoofed.kind(), ErrorKind::Forbidden);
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
        for (i, pair) in sig_hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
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

#[test]
fn mfa_step_up_guard_runs_inside_pipeline() {
    run(async {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let issuer = TokenIssuer::new("k1", b"super-secret-signing-key".to_vec());
        let access = TokenClaims {
            sub: String::from("user-1"),
            purpose: String::from("access"),
            iat: now,
            exp: now + 3_600,
            auth_time: now,
            ..Default::default()
        };
        let access_jwt = issuer.issue(&access).expect("access token");
        let fresh = TokenClaims {
            sub: String::from("user-1"),
            purpose: String::from("mfa"),
            iat: now,
            exp: now + 3_600,
            auth_time: now,
            ..Default::default()
        };
        let fresh_jwt = issuer.issue(&fresh).expect("fresh step-up");
        let stale = TokenClaims { auth_time: now - 1_000, ..fresh.clone() };
        let stale_jwt = issuer.issue(&stale).expect("stale step-up");
        let other = TokenClaims { sub: String::from("other"), ..fresh };
        let other_jwt = issuer.issue(&other).expect("other step-up");
        let router = AuthRouter::new(vec![CredentialSource::Bearer]).with_issuer(issuer);
        let table = RouteTable::new()
            .group("secure", RoutePolicy::new().with_mfa_step_up_max_age_secs(300))
            .route("/orders", "secure");
        let ctx = CallContext::new(
            TenantScope::Global,
            CorrelationId::new(Uuid::from_bytes([4; 16])),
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
        let mut pipeline = Pipeline::new()
            .with_auth(Box::new(RouterAuthHook::new(router)))
            .with_route_table(table.clone());
        let no_step = BTreeMap::from([(String::from("authorization"), format!("Bearer {access_jwt}"))]);
        let err = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &invoker, &no_step, "POST", "/orders"))
            .await
            .expect_err("missing step-up");
        assert_eq!(err.kind(), ErrorKind::Forbidden);
        assert_eq!(err.code(), "PERMISSION_DENIED");
        let mut headers = no_step;
        headers.insert(String::from("x-mfa-token"), fresh_jwt);
        let output = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &invoker, &headers, "POST", "/orders"))
            .await
            .expect("fresh step-up");
        assert_eq!(output.payload, b"ok");
        headers.insert(String::from("x-mfa-token"), stale_jwt);
        let err = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &invoker, &headers, "POST", "/orders"))
            .await
            .expect_err("stale step-up");
        assert_eq!(err.kind(), ErrorKind::Forbidden);
        assert_eq!(err.code(), "AUTH_RECENT_REQUIRED");
        headers.insert(String::from("x-mfa-token"), other_jwt);
        let err = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &invoker, &headers, "POST", "/orders"))
            .await
            .expect_err("other subject");
        assert_eq!(err.code(), "PERMISSION_DENIED");
        let mut unhooked = Pipeline::new().with_route_table(table);
        let empty = BTreeMap::new();
        let err = unhooked
            .invoke(PipelineRequest::new(&ctx, &call, &invoker, &empty, "POST", "/orders"))
            .await
            .expect_err("no auth hook");
        assert_eq!(err.kind(), ErrorKind::Forbidden);
    });
}

static ORDER_VIEW_TEXT_NODE: SchemaNode = SchemaNode::Primitive(PrimitiveKind::Str);
static ORDER_VIEW_FIELDS: [FieldDescriptor; 2] = [
    FieldDescriptor {
        name: "public_note",
        alias: None,
        schema: &ORDER_VIEW_TEXT_NODE,
        presence: Presence::Required,
        sensitivity: Sensitivity::Normal,
        constraints: &[],
        default_value: None,
        min_role: ProjectionRole::Public,
    },
    FieldDescriptor {
        name: "internal_secret",
        alias: None,
        schema: &ORDER_VIEW_TEXT_NODE,
        presence: Presence::Required,
        sensitivity: Sensitivity::Normal,
        constraints: &[],
        default_value: None,
        min_role: ProjectionRole::Authenticated,
    },
];
static ORDER_VIEW_OUTPUT_SCHEMA: SchemaDescriptor = SchemaDescriptor {
    name: "OrderView",
    fields: &ORDER_VIEW_FIELDS,
    unknown_fields: UnknownFieldsPolicy::Reject,
};

#[derive(Debug)]
struct InspectingInvoker {
    seen_tenant: std::sync::Arc<std::sync::Mutex<Option<TenantScope>>>,
    seen_role: std::sync::Arc<std::sync::Mutex<Option<ProjectionRole>>>,
}

impl OperationInvoker for InspectingInvoker {
    fn invoke<'a>(
        &'a self,
        ctx: &'a CallContext,
        _call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            *self.seen_tenant.lock().expect("lock tenant") = Some(ctx.tenant());
            *self.seen_role.lock().expect("lock role") = Some(ctx.role());
            Ok(OperationOutput {
                status: 200,
                payload: br#"{"public_note":"open","internal_secret":"hidden"}"#.to_vec(),
                metadata: BTreeMap::new(),
            })
        })
    }
}

#[test]
fn jwt_tenant_roles_and_projection_reach_handler_and_egress() {
    run(async {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        let tenant_uuid = Uuid::from_bytes([7; 16]);
        let issuer = TokenIssuer::new("k1", b"super-secret-signing-key".to_vec());
        let jwt = issuer
            .issue(&TokenClaims {
                sub: String::from("user-42"),
                purpose: String::from("access"),
                iat: now,
                exp: now + 3_600,
                auth_time: now,
                tenant_id: Some(tenant_uuid.to_string()),
                roles: vec![String::from("admin")],
                ..Default::default()
            })
            .expect("jwt");
        let mut auth = AuthRouter::new(vec![CredentialSource::Bearer]).with_issuer(issuer);
        auth.add_api_key("sk-admin-named-no-role", "admin").expect("key");
        let table = RouteTable::new()
            .group("orders", RoutePolicy::new().with_output_schema(&ORDER_VIEW_OUTPUT_SCHEMA))
            .route("/orders", "orders");
        let seen_tenant = std::sync::Arc::new(std::sync::Mutex::new(None));
        let seen_role = std::sync::Arc::new(std::sync::Mutex::new(None));
        let invoker = InspectingInvoker {
            seen_tenant: std::sync::Arc::clone(&seen_tenant),
            seen_role: std::sync::Arc::clone(&seen_role),
        };
        let mut pipeline = Pipeline::new()
            .with_auth(Box::new(RouterAuthHook::new(auth)))
            .with_guard(Box::new(RoleRouteGuard::new(roles())))
            .with_route_table(table.clone());
        let call = OperationCall {
            operation: String::from("orders.create"),
            payload: Vec::new(),
            metadata: BTreeMap::new(),
        };
        let ctx = CallContext::new(
            TenantScope::Global,
            CorrelationId::default(),
            CancellationToken::new(),
            ReadConsistency::Primary,
            ProjectionRole::Public,
        );
        let headers = BTreeMap::from([(String::from("authorization"), format!("Bearer {jwt}"))]);
        let output = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &invoker, &headers, "GET", "/orders"))
            .await
            .expect("authorized jwt");
        assert_eq!(*seen_tenant.lock().expect("tenant"), Some(TenantScope::Tenant(tenant_uuid)));
        assert_eq!(*seen_role.lock().expect("role"), Some(ProjectionRole::Admin));
        let body = String::from_utf8_lossy(&output.payload);
        assert!(body.contains("internal_secret"), "authenticated output keeps secret field: {body}");

        let mut anon_pipeline = Pipeline::new()
            .with_auth(Box::new(RouterAuthHook::new(router())))
            .with_route_table(table);
        let bogus_ctx = CallContext::new(
            TenantScope::Global,
            CorrelationId::default(),
            CancellationToken::new(),
            ReadConsistency::Primary,
            ProjectionRole::Authenticated,
        );
        let anon = anon_pipeline
            .invoke(PipelineRequest::new(&bogus_ctx, &call, &invoker, &BTreeMap::new(), "GET", "/orders"))
            .await
            .expect("anonymous route succeeds");
        assert_eq!(*seen_role.lock().expect("anon role"), Some(ProjectionRole::Public));
        let anon_body = String::from_utf8_lossy(&anon.payload);
        assert!(!anon_body.contains("internal_secret"), "anonymous response must drop authenticated fields: {anon_body}");
    });
}
