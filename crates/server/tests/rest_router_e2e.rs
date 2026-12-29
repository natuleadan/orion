#![cfg(all(feature = "resilience", feature = "rest"))]
#![allow(missing_docs, reason = "integration test")]

use std::collections::BTreeMap;
use std::sync::Arc;

use orion_contracts::{CancellationToken, OperationOutput};
use orion_server::{AppBuilder, BearerToken, BindAddress, PageParams, RestRequest, RestRouterInvoker, append_set_cookie};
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
async fn rest_router_invoker_dispatches_params_from_call_and_http_statuses_over_tcp() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    drop(listener);

    let router = RestRouterInvoker::new()
        .get("/users/:id", |req: RestRequest<'_>| {
            Box::pin(async move {
                let id = req.param("id").unwrap_or("");
                let (BearerToken(tok), page) = req.extract::<(BearerToken, PageParams)>()?;
                let body = format!("{{\"id\":\"{id}\",\"tok\":\"{tok}\",\"limit\":{}}}", page.limit);
                Ok(OperationOutput {
                    status: 200,
                    payload: body.into_bytes(),
                    metadata: BTreeMap::new(),
                })
            })
        })
        .post("/users", |_req: RestRequest<'_>| {
            Box::pin(async move {
                let mut metadata = BTreeMap::new();
                append_set_cookie(&mut metadata, "sid=u1; Path=/; HttpOnly");
                append_set_cookie(&mut metadata, "csrf=c1; Path=/; SameSite=Lax");
                Ok(OperationOutput {
                    status: 201,
                    payload: br#"{"created":true}"#.to_vec(),
                    metadata,
                })
            })
        })
        .delete("/users/:id", |_req: RestRequest<'_>| {
            Box::pin(async move {
                Ok(OperationOutput {
                    status: 204,
                    payload: Vec::new(),
                    metadata: BTreeMap::new(),
                })
            })
        });

    let cancel = CancellationToken::new();
    let app = AppBuilder::new()
        .with_bind(BindAddress::Tcp(addr))
        .with_invoker(Arc::new(router))
        .with_cancellation(cancel.clone())
        .build()
        .expect("app");
    let server = tokio::spawn(async move { app.run().await });
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;

    let get_resp = send_raw(
        addr,
        b"GET /users/42?limit=15 HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer secret-jwt\r\nconnection: close\r\n\r\n",
    )
    .await;
    assert!(get_resp.contains("HTTP/1.1 200 OK"), "{get_resp}");
    assert!(get_resp.contains(r#"{"id":"42","tok":"secret-jwt","limit":15}"#), "{get_resp}");

    let head_resp = send_raw(
        addr,
        b"HEAD /users/42?limit=15 HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer secret-jwt\r\nconnection: close\r\n\r\n",
    )
    .await;
    assert!(head_resp.contains("HTTP/1.1 200 OK"), "{head_resp}");
    assert!(head_resp.contains("content-length:"), "{head_resp}");
    assert!(head_resp.ends_with("\r\n\r\n"), "HEAD must carry empty body: {head_resp}");

    let post_resp = send_raw(
        addr,
        b"POST /users HTTP/1.1\r\nhost: localhost\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
    )
    .await;
    assert!(post_resp.contains("HTTP/1.1 201 Created"), "{post_resp}");
    assert_eq!(post_resp.matches("set-cookie:").count(), 2, "{post_resp}");

    let del_resp = send_raw(
        addr,
        b"DELETE /users/42 HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n",
    )
    .await;
    assert!(del_resp.contains("HTTP/1.1 204 No Content"), "{del_resp}");
    assert!(!del_resp.contains("content-length:"), "{del_resp}");

    let missing_resp = send_raw(
        addr,
        b"GET /unknown HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n",
    )
    .await;
    assert!(missing_resp.contains("HTTP/1.1 404 Not Found"), "{missing_resp}");

    let bad_method = send_raw(
        addr,
        b"PATCH /users HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n",
    )
    .await;
    assert!(bad_method.contains("HTTP/1.1 405 Method Not Allowed"), "{bad_method}");

    cancel.cancel();
    let _ = server.await;
}

#[tokio::test]
async fn trailing_slash_opt_in_redirects_307_over_tcp_without_running_the_handler() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    drop(listener);

    let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = std::sync::Arc::clone(&calls);
    let router = RestRouterInvoker::new().route_with_policy(
        "GET",
        "/orders",
        &orion_server::RoutePolicy::new().with_trailing_slash_redirect(),
        move |_req: RestRequest<'_>| {
            let seen = std::sync::Arc::clone(&seen);
            Box::pin(async move {
                seen.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                Ok(OperationOutput { status: 200, payload: b"ok".to_vec(), metadata: BTreeMap::new() })
            })
        },
    );

    let cancel = CancellationToken::new();
    let app = AppBuilder::new()
        .with_bind(BindAddress::Tcp(addr))
        .with_invoker(Arc::new(router))
        .with_cancellation(cancel.clone())
        .build()
        .expect("app");
    let server = tokio::spawn(async move { app.run().await });
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        if TcpStream::connect(addr).await.is_ok() {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "listener did not become ready on {addr}");
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }

    let redirect = send_raw(
        addr,
        b"GET /orders/?page=2 HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n",
    )
    .await;
    assert!(redirect.contains("HTTP/1.1 307"), "opt-in slash form redirects over TCP: {redirect}");
    assert!(redirect.to_ascii_lowercase().contains("location: /orders?page=2"), "safe query preserved: {redirect}");
    assert_eq!(calls.load(std::sync::atomic::Ordering::Acquire), 0, "handler must not run for a redirect");

    let canonical = send_raw(
        addr,
        b"GET /orders HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n",
    )
    .await;
    assert!(canonical.contains("HTTP/1.1 200"), "canonical form serves: {canonical}");
    assert_eq!(calls.load(std::sync::atomic::Ordering::Acquire), 1, "canonical handler ran once");

    let options = send_raw(
        addr,
        b"OPTIONS /orders/ HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n",
    )
    .await;
    assert!(!options.starts_with("HTTP/1.1 307"), "OPTIONS never redirects: {options}");
    assert_eq!(calls.load(std::sync::atomic::Ordering::Acquire), 1, "OPTIONS does not run the GET handler");

    cancel.cancel();
    let _ = server.await;
}
