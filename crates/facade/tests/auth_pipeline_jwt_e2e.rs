#![cfg(all(feature = "resilience", feature = "rest", feature = "auth"))]
#![allow(missing_docs, reason = "integration test")]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use orion_auth::{AuthRouter, CredentialSource, RoleHierarchy, TokenClaims, TokenIssuer};
use orion_codec::JsonValue;
use orion_contracts::{CancellationToken, OperationOutput};
use orion_facade::{
    AppBuilder, BindAddress, JsonPayload, Pipeline, RestRequest, RestRouterInvoker, RoleRouteGuard,
    RouterAuthHook,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

async fn send_raw(addr: std::net::SocketAddr, req: &[u8]) -> String {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream.write_all(req).await.expect("write");
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.expect("read");
    String::from_utf8_lossy(&buf).into_owned()
}

fn issue_access_jwt(issuer: &TokenIssuer, sub: &str, now: u64) -> String {
    issuer
        .issue(&TokenClaims {
            sub: String::from(sub),
            purpose: String::from("access"),
            iat: now,
            exp: now + 600,
            auth_time: now,
            ..Default::default()
        })
        .expect("jwt")
}

#[tokio::test]
async fn auth_pipeline_jwt_roles_revocation_and_raw_plus_json_over_tcp() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    drop(listener);

    let now = now_secs();
    let issuer = TokenIssuer::new("k1", b"secret-key-at-least-32-bytes-ok!".to_vec());
    let valid_jwt = issue_access_jwt(&issuer, "user-1", now);
    let viewer_jwt = issue_access_jwt(&issuer, "user-2", now);
    let revoked_jwt = issue_access_jwt(&issuer, "revoked-user", now);

    let mut auth = AuthRouter::new(vec![CredentialSource::Bearer]).with_issuer(issuer);
    auth.revoke_tokens_before("revoked-user", now + 100);
    let auth_factory = auth.clone();

    let mut roles = RoleHierarchy::new();
    roles.grant("admin", "POST /orders");

    let router = RestRouterInvoker::new().post("/orders", |req: RestRequest<'_>| {
        Box::pin(async move {
            let raw_len = req.body.len();
            let JsonPayload(val) = req.extract::<JsonPayload>()?;
            let item = match val {
                JsonValue::Object(map) => match map.get("item") {
                    Some(JsonValue::String(s)) => s.clone(),
                    _ => String::new(),
                },
                _ => String::new(),
            };
            let body = format!("{{\"item\":\"{item}\",\"raw_len\":{raw_len}}}");
            Ok(OperationOutput {
                status: 201,
                payload: body.into_bytes(),
                metadata: BTreeMap::new(),
            })
        })
    });

    let cancel = CancellationToken::new();
    let app = AppBuilder::new()
        .with_bind(BindAddress::Tcp(addr))
        .with_auth_router(Arc::new(auth))
        .with_pipeline_factory(Arc::new(move || {
            let guard = RoleRouteGuard::new(roles.clone())
                .with_subject_roles("user-1", vec![String::from("admin")])
                .with_subject_roles("user-2", vec![String::from("viewer")])
                .with_subject_roles("revoked-user", vec![String::from("admin")]);
            Pipeline::new()
                .with_auth(Box::new(RouterAuthHook::new(auth_factory.clone())))
                .with_guard(Box::new(guard))
        }))
        .with_invoker(Arc::new(router))
        .with_cancellation(cancel.clone())
        .build()
        .expect("build");
    let server = tokio::spawn(async move { app.run().await });
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;

    let unauth = send_raw(
        addr,
        b"POST /orders HTTP/1.1\r\nhost: localhost\r\ncontent-length: 15\r\nconnection: close\r\n\r\n{\"item\":\"book\"}",
    )
    .await;
    assert!(unauth.contains("HTTP/1.1 401"), "{unauth}");

    let forbidden = send_raw(
        addr,
        format!(
            "POST /orders HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {viewer_jwt}\r\ncontent-length: 15\r\nconnection: close\r\n\r\n{{\"item\":\"book\"}}"
        )
        .as_bytes(),
    )
    .await;
    assert!(forbidden.contains("HTTP/1.1 403"), "{forbidden}");

    let revoked = send_raw(
        addr,
        format!(
            "POST /orders HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {revoked_jwt}\r\ncontent-length: 15\r\nconnection: close\r\n\r\n{{\"item\":\"book\"}}"
        )
        .as_bytes(),
    )
    .await;
    assert!(revoked.contains("HTTP/1.1 401"), "{revoked}");

    let ok = send_raw(
        addr,
        format!(
            "POST /orders HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {valid_jwt}\r\ncontent-length: 15\r\nconnection: close\r\n\r\n{{\"item\":\"book\"}}"
        )
        .as_bytes(),
    )
    .await;
    assert!(ok.contains("HTTP/1.1 201 Created"), "{ok}");
    assert!(ok.contains("{\"item\":\"book\",\"raw_len\":15}"), "{ok}");

    cancel.cancel();
    let _ = server.await;
}
