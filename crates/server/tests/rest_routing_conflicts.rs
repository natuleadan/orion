#![cfg(all(feature = "resilience", feature = "rest"))]
#![allow(missing_docs, reason = "integration test")]

use std::collections::BTreeMap;
use std::sync::Arc;

use orion_contracts::{CancellationToken, DomainError, ErrorKind, OperationOutput};
use orion_server::{AppBuilder, BindAddress, RestRequest, RestRouterInvoker};
use orion_transport_rest::params::{
    parse_bool, parse_float, parse_int, parse_uuid, trim, with_default,
};
use orion_transport_rest::redirect::referer_return_target;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

async fn send_raw(addr: std::net::SocketAddr, req: &[u8]) -> String {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream.write_all(req).await.expect("write");
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.expect("read");
    String::from_utf8_lossy(&buf).into_owned()
}

#[test]
#[should_panic(expected = "duplicate route")]
fn ambiguous_param_routes_fail_fast_at_startup() {
    let _ = RestRouterInvoker::new()
        .get("/users/:id", |_req| Box::pin(async { unreachable!() }))
        .get("/users/:user_id", |_req| Box::pin(async { unreachable!() }));
}

#[test]
#[should_panic(expected = "duplicate route")]
fn ambiguous_wildcard_routes_fail_fast_at_startup() {
    let _ = RestRouterInvoker::new()
        .get("/files/*a", |_req| Box::pin(async { unreachable!() }))
        .get("/files/*b", |_req| Box::pin(async { unreachable!() }));
}

#[test]
fn param_pipes_and_back_referer_handle_valid_and_hostile_inputs() {
    assert_eq!(parse_int::<i64>().parse("42").expect("int"), 42);
    assert!(parse_int::<i64>().parse("abc").is_err());
    assert!((parse_float::<f64>().parse("3.5").expect("float") - 3.5).abs() < 1e-9);
    assert!(parse_float::<f64>().parse("nan-x").is_err());
    assert!(parse_bool::<&str>().parse("true").expect("bool"));
    assert!(parse_bool::<&str>().parse("maybe").is_err());
    assert!(parse_uuid::<&str>().parse("550e8400-e29b-41d4-a716-446655440000").is_ok());
    assert!(parse_uuid::<&str>().parse("not-a-uuid").is_err());
    assert_eq!(trim::<&str>().parse("  ok \t").expect("trim"), "ok");
    assert_eq!(with_default::<&str>(7).parse("").expect("default"), 7);

    assert_eq!(
        referer_return_target(Some("https://api.example.com:8443/orders?p=1"), "api.example.com"),
        Some(String::from("/orders?p=1"))
    );
    assert_eq!(
        referer_return_target(Some("https://evil.example/phish"), "api.example.com"),
        None
    );
    assert_eq!(
        referer_return_target(Some("https://api.example.com@evil.example/x"), "api.example.com"),
        None
    );
    assert_eq!(
        referer_return_target(Some("https://api.example.com//evil"), "api.example.com"),
        None
    );
    assert_eq!(
        referer_return_target(Some("https://api.example.com/ok#frag"), "api.example.com"),
        None
    );
    assert_eq!(
        referer_return_target(Some("https://api.example.com/ok\r\n"), "api.example.com"),
        None
    );
}

#[tokio::test]
async fn error_kind_matrix_and_route_precedence_over_tcp() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    drop(listener);

    let router = RestRouterInvoker::new()
        .get("/users/me", |_req: RestRequest<'_>| {
            Box::pin(async {
                Ok(OperationOutput {
                    status: 200,
                    payload: b"exact:me".to_vec(),
                    metadata: BTreeMap::new(),
                })
            })
        })
        .get("/users/:id", |req: RestRequest<'_>| {
            Box::pin(async move {
                let id = req.param("id").unwrap_or("");
                Ok(OperationOutput {
                    status: 200,
                    payload: format!("param:{id}").into_bytes(),
                    metadata: BTreeMap::new(),
                })
            })
        })
        .get("/users/*rest", |req: RestRequest<'_>| {
            Box::pin(async move {
                let rest = req.param("rest").unwrap_or("");
                Ok(OperationOutput {
                    status: 200,
                    payload: format!("wild:{rest}").into_bytes(),
                    metadata: BTreeMap::new(),
                })
            })
        })
        .get("/err/:kind", |req: RestRequest<'_>| {
            Box::pin(async move {
                let kind = match req.param("kind").unwrap_or("") {
                    "invalid" => ErrorKind::InvalidInput,
                    "large" => ErrorKind::PayloadTooLarge,
                    "media" => ErrorKind::UnsupportedMediaType,
                    "req-timeout" => ErrorKind::RequestTimeout,
                    "unauth" => ErrorKind::Unauthorized,
                    "forbidden" => ErrorKind::Forbidden,
                    "method" => ErrorKind::MethodNotAllowed,
                    "notfound" => ErrorKind::NotFound,
                    "exists" => ErrorKind::AlreadyExists,
                    "conflict" => ErrorKind::Conflict,
                    "rate" => ErrorKind::RateLimited,
                    "unavail" => ErrorKind::Unavailable,
                    "timeout" => ErrorKind::Timeout,
                    _ => ErrorKind::Internal,
                };
                Err(DomainError::new(kind, "TEST_CODE", "matrix check"))
            })
        });

    let cancel = CancellationToken::new();
    let app = AppBuilder::new()
        .with_bind(BindAddress::Tcp(addr))
        .with_invoker(Arc::new(router))
        .with_cancellation(cancel.clone())
        .build()
        .expect("build");
    let server = tokio::spawn(async move { app.run().await });
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;

    let exact = send_raw(addr, b"GET /users/me HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n").await;
    assert!(exact.ends_with("exact:me"), "{exact}");
    let param = send_raw(addr, b"GET /users/99 HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n").await;
    assert!(param.ends_with("param:99"), "{param}");
    let wild = send_raw(addr, b"GET /users/99/keys HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n").await;
    assert!(wild.ends_with("wild:99/keys"), "{wild}");

    let cases = [
        ("invalid", "422"),
        ("large", "413"),
        ("media", "415"),
        ("req-timeout", "408"),
        ("unauth", "401"),
        ("forbidden", "403"),
        ("method", "405"),
        ("notfound", "404"),
        ("exists", "409"),
        ("conflict", "409"),
        ("rate", "429"),
        ("unavail", "503"),
        ("timeout", "504"),
        ("internal", "500"),
    ];
    for (slug, expected_status) in cases {
        let req = format!("GET /err/{slug} HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n");
        let resp = send_raw(addr, req.as_bytes()).await;
        let line = resp.lines().next().unwrap_or("");
        assert!(line.contains(expected_status), "slug={slug} got={line}");
    }

    cancel.cancel();
    let _ = server.await;
}
