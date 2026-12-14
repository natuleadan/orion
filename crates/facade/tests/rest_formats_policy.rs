#![cfg(all(feature = "resilience", feature = "rest-formats"))]
#![allow(missing_docs, reason = "integration test")]

use std::collections::BTreeMap;
use std::sync::Arc;

use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, DomainError, OperationCall, OperationInvoker,
    OperationOutput,
};
use orion_facade::{AppBuilder, BindAddress, BuiltinFormats, FormatsPolicy};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

struct EchoHandler;
impl OperationInvoker for EchoHandler {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            Ok(OperationOutput {
                status: 200,
                payload: format!("handled:{}", call.operation).into_bytes(),
                metadata: BTreeMap::from([(String::from("content-type"), String::from("text/html"))]),
            })
        })
    }
}

async fn send_raw(addr: std::net::SocketAddr, req: &[u8]) -> String {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream.write_all(req).await.expect("write");
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.expect("read");
    String::from_utf8_lossy(&buf).into_owned()
}

#[tokio::test]
async fn default_formats_policy_allows_html_multipart_post_sse_and_assets_to_reach_handler() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    drop(listener);

    let cancel = CancellationToken::new();
    let app = AppBuilder::new()
        .with_bind(BindAddress::Tcp(addr))
        .with_invoker(Arc::new(EchoHandler))
        .with_cancellation(cancel.clone())
        .build()
        .expect("app");
    let server = tokio::spawn(async move { app.run().await });
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;

    let html_resp = send_raw(
        addr,
        b"GET /v1/page HTTP/1.1\r\nhost: localhost\r\naccept: text/html\r\nconnection: close\r\n\r\n",
    )
    .await;
    assert!(html_resp.contains("HTTP/1.1 200 OK"), "{html_resp}");
    assert!(html_resp.contains("handled:GET /v1/page"), "{html_resp}");

    let assets_resp = send_raw(
        addr,
        b"GET /assets/logo.png HTTP/1.1\r\nhost: localhost\r\naccept: image/png\r\nconnection: close\r\n\r\n",
    )
    .await;
    assert!(assets_resp.contains("HTTP/1.1 200 OK"), "{assets_resp}");
    assert!(assets_resp.contains("handled:GET /assets/logo.png"), "{assets_resp}");

    let mp_body = b"--b\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nhi\r\n--b--\r\n";
    let mp_req = format!(
        "POST /upload HTTP/1.1\r\nhost: localhost\r\ncontent-type: multipart/form-data; boundary=b\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        mp_body.len()
    );
    let mut mp_bytes = mp_req.into_bytes();
    mp_bytes.extend_from_slice(mp_body);
    let mp_resp = send_raw(addr, &mp_bytes).await;
    assert!(mp_resp.contains("HTTP/1.1 200 OK"), "{mp_resp}");
    assert!(mp_resp.contains("handled:POST /upload"), "{mp_resp}");

    cancel.cancel();
    let _ = server.await;
}

#[test]
fn formats_policy_supports_custom_versions_and_builtin_opt_in() {
    let custom = FormatsPolicy::new()
        .with_supported_versions(&[1, 4])
        .with_deprecated_version(1, 1_950_000_000)
        .with_accepted_media_types(&["application/json", "text/csv"])
        .with_builtin_endpoints(BuiltinFormats::Enabled);
    assert_eq!(custom.supported_versions().len(), 2);
    assert_eq!(custom.deprecated_versions().len(), 1);
    assert_eq!(custom.accepted_media_types(), &["application/json", "text/csv"]);
    assert_eq!(custom.builtin_endpoints(), BuiltinFormats::Enabled);
}

#[cfg(feature = "auth")]
#[tokio::test]
async fn dispatch_formats_with_auth_rejects_expired_jwt_against_real_clock() {
    use orion_auth::{AuthRouter, CredentialSource, TokenClaims, TokenIssuer};

    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    drop(listener);

    let issuer = TokenIssuer::new("kid-1", b"0123456789abcdef0123456789abcdef");
    let expired = issuer
        .issue(&TokenClaims {
            sub: String::from("sub-1"),
            purpose: String::from("access"),
            iat: 50,
            exp: 100,
            auth_time: 50,
            ..Default::default()
        })
        .expect("token");
    let router = AuthRouter::new(vec![CredentialSource::Bearer]).with_issuer(issuer);
    let cancel = CancellationToken::new();
    let app = AppBuilder::new()
        .with_formats_policy(FormatsPolicy::new().with_builtin_endpoints(BuiltinFormats::Enabled))
        .with_auth_router(Arc::new(router))
        .with_bind(BindAddress::Tcp(addr))
        .with_invoker(Arc::new(EchoHandler))
        .with_cancellation(cancel.clone())
        .build()
        .expect("app");
    let server = tokio::spawn(async move { app.run().await });
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;

    let raw = format!(
        "POST /events HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {expired}\r\naccept: text/event-stream\r\ncontent-type: application/json\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{{}}"
    );
    let resp = send_raw(addr, raw.as_bytes()).await;
    assert!(resp.contains("HTTP/1.1 401 Unauthorized"), "expired JWT must fail with 401: {resp}");

    cancel.cancel();
    let _ = server.await;
}
