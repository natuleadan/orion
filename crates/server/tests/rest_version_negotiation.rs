#![cfg(all(feature = "resilience", feature = "rest", feature = "rest-formats"))]
#![allow(missing_docs, reason = "integration test")]

use std::collections::BTreeMap;
use std::sync::Arc;

use orion_contracts::{CancellationToken, OperationOutput};
use orion_server::{AppBuilder, BindAddress, FormatsPolicy, RestRouterInvoker};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

async fn send_raw(addr: std::net::SocketAddr, req: &[u8]) -> String {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream.write_all(req).await.expect("write");
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.expect("read");
    String::from_utf8_lossy(&buf).into_owned()
}

#[tokio::test]
async fn multi_version_policy_accepts_arbitrary_versions_and_rejects_q0() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    drop(listener);

    let router = RestRouterInvoker::new()
        .get("/v2/items", |_req| {
            Box::pin(async {
                Ok(OperationOutput {
                    status: 200,
                    payload: b"v2-ok".to_vec(),
                    metadata: BTreeMap::new(),
                })
            })
        })
        .get("/v5/items", |_req| {
            Box::pin(async {
                Ok(OperationOutput {
                    status: 200,
                    payload: b"v5-ok".to_vec(),
                    metadata: BTreeMap::new(),
                })
            })
        });

    let policy = FormatsPolicy::new()
        .with_supported_versions(&[2, 5])
        .with_deprecated_version(2, 1_900_000_000)
        .with_accepted_media_types(&["application/json"]);

    let cancel = CancellationToken::new();
    let app = AppBuilder::new()
        .with_bind(BindAddress::Tcp(addr))
        .with_invoker(Arc::new(router))
        .with_formats_policy(policy)
        .with_cancellation(cancel.clone())
        .build()
        .expect("build");
    let server = tokio::spawn(async move { app.run().await });
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;

    let v2 = send_raw(
        addr,
        b"GET /v2/items HTTP/1.1\r\nhost: localhost\r\naccept: application/json\r\nconnection: close\r\n\r\n",
    )
    .await;
    assert!(v2.contains("HTTP/1.1 200 OK"), "{v2}");
    assert!(v2.to_ascii_lowercase().contains("deprecation:"), "{v2}");
    assert!(v2.to_ascii_lowercase().contains("sunset:"), "{v2}");

    let v5 = send_raw(
        addr,
        b"GET /v5/items HTTP/1.1\r\nhost: localhost\r\naccept: application/json\r\nconnection: close\r\n\r\n",
    )
    .await;
    assert!(v5.contains("HTTP/1.1 200 OK"), "{v5}");
    assert!(!v5.to_ascii_lowercase().contains("deprecation:"), "{v5}");
    assert!(v5.to_ascii_lowercase().contains("vary: accept"), "negotiated response carries Vary: Accept: {v5}");

    let v1 = send_raw(
        addr,
        b"GET /v1/items HTTP/1.1\r\nhost: localhost\r\naccept: application/json\r\nconnection: close\r\n\r\n",
    )
    .await;
    assert!(v1.contains("HTTP/1.1 410") || v1.contains("HTTP/1.1 406"), "{v1}");

    let q0 = send_raw(
        addr,
        b"GET /v5/items HTTP/1.1\r\nhost: localhost\r\naccept: application/json;q=0\r\nconnection: close\r\n\r\n",
    )
    .await;
    assert!(q0.contains("HTTP/1.1 406"), "{q0}");
    assert!(q0.to_ascii_lowercase().contains("vary: accept"), "format rejection carries Vary: Accept: {q0}");

    cancel.cancel();
    let _ = server.await;
}
