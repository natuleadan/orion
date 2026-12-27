//! Served route proving principal, 401/403, role hierarchy and tenant isolation with a real `AuthRouter`.

#![cfg(all(feature = "resilience", feature = "auth"))]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use orion_auth::{AuthRouter, CredentialSource, RoleHierarchy};
use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, DomainError, OperationCall, OperationInvoker,
    OperationOutput, TenantScope, Uuid,
};
use orion_runtime::{HookRegistry, LifecycleEvent};
use orion_server::{AppBuilder, BindAddress, Pipeline, RoleRouteGuard, RouterAuthHook, StartMode};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

#[derive(Debug)]
struct ContextEcho;

impl OperationInvoker for ContextEcho {
    fn invoke<'a>(&'a self, ctx: &'a CallContext, _call: OperationCall) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        let principal = ctx.principal();
        let subject = principal.map_or("anonymous", orion_contracts::AuthPrincipal::subject);
        let tenant_claim = principal.map_or("none", |p| p.claim("tenant_id").unwrap_or("none"));
        let scope = match ctx.tenant() {
            TenantScope::Tenant(id) => id.to_string(),
            TenantScope::Global => String::from("global"),
            _ => String::from("other"),
        };
        let body = format!("{subject}|{tenant_claim}|{scope}");
        Box::pin(async move { Ok(OperationOutput { status: 200, payload: body.into_bytes(), metadata: BTreeMap::default() }) })
    }
}

fn ephemeral_addr() -> SocketAddr {
    std::net::TcpListener::bind("127.0.0.1:0").expect("bind").local_addr().expect("addr")
}

fn ready_hooks() -> (Arc<HookRegistry>, Arc<AtomicBool>) {
    let flag = Arc::new(AtomicBool::new(false));
    let sink = Arc::clone(&flag);
    let mut reg = HookRegistry::new();
    reg.subscribe("ready", LifecycleEvent::ListenerReady, move |_| { sink.store(true, Ordering::Release); });
    (Arc::new(reg), flag)
}

async fn wait_ready(flag: &AtomicBool) {
    for _ in 0..200 {
        if flag.load(Ordering::Acquire) { return; }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("server did not emit ListenerReady");
}

async fn send(addr: SocketAddr, request: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream.write_all(request.as_bytes()).await.expect("write");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read");
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status = text.lines().next().and_then(|l| l.split_whitespace().nth(1)).and_then(|c| c.parse().ok()).expect("status");
    let body = text.split_once("\r\n\r\n").map_or(String::new(), |(_, b)| b.to_string());
    (status, body)
}

#[tokio::test]
async fn served_route_enforces_auth_roles_hierarchy_and_ignores_spoofed_tenant_header() {
    let tenant_a = Uuid::from_bytes([1; 16]);
    let tenant_b = Uuid::from_bytes([2; 16]);
    let mut auth = AuthRouter::new(vec![CredentialSource::ApiKey]);
    auth.add_api_key_with_claims("sk-viewer", "viewer-subj", Some(tenant_a.to_string()), vec![String::from("viewer")])
        .expect("viewer key");
    auth.add_api_key_with_claims("sk-admin", "admin-subj", Some(tenant_a.to_string()), vec![String::from("admin")])
        .expect("admin key");
    let mut roles = RoleHierarchy::new();
    roles.grant("viewer", "GET /whoami");
    roles.grant("editor", "GET /admin");
    roles.add_inheritance("admin", "editor").expect("admin inherits editor");

    let auth_factory = auth.clone();
    let roles_factory = roles.clone();
    let addr = ephemeral_addr();
    let (hooks, ready) = ready_hooks();
    let cancel = CancellationToken::new();
    let app = AppBuilder::new()
        .with_mode(StartMode::Serve)
        .with_bind(BindAddress::Tcp(addr))
        .with_invoker(Arc::new(ContextEcho))
        .with_auth_router(Arc::new(auth))
        .with_pipeline_factory(Arc::new(move || {
            Pipeline::new()
                .with_auth(Box::new(RouterAuthHook::new(auth_factory.clone())))
                .with_guard(Box::new(RoleRouteGuard::new(roles_factory.clone())))
        }))
        .with_hooks(hooks)
        .with_cancellation(cancel.clone())
        .build()
        .expect("build");
    let server = tokio::spawn(async move { app.run().await });
    wait_ready(&ready).await;

    let (status, body) = send(addr, "GET /whoami HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await;
    assert_eq!(status, 401, "unauthenticated request denied: {body}");

    let (status, body) = send(
        addr,
        "GET /admin HTTP/1.1\r\nHost: localhost\r\nx-api-key: sk-viewer\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, 403, "viewer lacks required permission: {body}");

    let (status, body) = send(
        addr,
        "GET /whoami HTTP/1.1\r\nHost: localhost\r\nx-api-key: sk-viewer\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body, format!("viewer-subj|{tenant_a}|{tenant_a}"), "principal and tenant come from key claims");

    let (status, body) = send(
        addr,
        "GET /admin HTTP/1.1\r\nHost: localhost\r\nx-api-key: sk-admin\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, 200, "admin inherits editor permission: {body}");
    assert_eq!(body, format!("admin-subj|{tenant_a}|{tenant_a}"));

    let (status, body) = send(
        addr,
        &format!(
            "GET /admin HTTP/1.1\r\nHost: localhost\r\nx-api-key: sk-admin\r\nx-tenant-id: {tenant_b}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body,
        format!("admin-subj|{tenant_a}|{tenant_a}"),
        "spoofed x-tenant-id must not change principal tenant or call scope"
    );
    assert!(!body.contains(&tenant_b.to_string()), "tenant B never enters the context");

    cancel.cancel();
    let _ = server.await;
}
