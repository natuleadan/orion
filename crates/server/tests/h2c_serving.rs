//! Prior-knowledge HTTP/2 serving on the TCP listener (h2c).

use std::collections::{BTreeMap, VecDeque};
use std::convert::Infallible;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use http_body::{Body, Frame};
use hyper::body::Bytes;
use hyper::rt::{Executor, Read, ReadBufCursor, Write};
use tokio::io::{AsyncRead, AsyncWrite, AsyncReadExt, AsyncWriteExt};

use orion_contracts::{
    AccessLogMode, BoxFuture, CallContext, DomainError, LogSink, OperationCall, OperationInvoker,
    OperationOutput,
};
use orion_server::{AppBuilder, BindAddress, StartMode};

#[derive(Debug)]
struct EchoInvoker;

impl OperationInvoker for EchoInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            Ok(OperationOutput {
                status: 200,
                payload: b"hello-h2".to_vec(),
                metadata: BTreeMap::from([(
                    String::from("content-type"),
                    String::from("text/plain"),
                )]),
            })
        })
    }
}

#[derive(Clone, Default)]
struct TestExecutor;

impl<Fut> Executor<Fut> for TestExecutor
where
    Fut: std::future::Future + Send + 'static,
    Fut::Output: Send + 'static,
{
    fn execute(&self, future: Fut) {
        tokio::spawn(future);
    }
}

struct TestIo<T>(T);

impl<T> Read for TestIo<T>
where
    T: AsyncRead + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: ReadBufCursor<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        let limit = buf.remaining().min(4096);
        let mut tmp = [0u8; 4096];
        let mut read_buf = tokio::io::ReadBuf::new(&mut tmp[..limit]);
        match Pin::new(&mut self.0).poll_read(cx, &mut read_buf) {
            Poll::Ready(Ok(())) => {
                let filled = read_buf.filled().len();
                buf.put_slice(&tmp[..filled]);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<T> Write for TestIo<T>
where
    T: AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, std::io::Error>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

struct OwnedBody {
    chunks: VecDeque<Bytes>,
}

impl OwnedBody {
    fn new(body: Vec<u8>) -> Self {
        Self { chunks: VecDeque::from([Bytes::from(body)]) }
    }
}

impl Body for OwnedBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        Poll::Ready(self.chunks.pop_front().map(|chunk| Ok(Frame::data(chunk))))
    }
}

async fn collect<B>(body: B) -> Vec<u8>
where
    B: Body<Data = Bytes> + Unpin,
{
    let mut body = Box::pin(body);
    let mut out = Vec::new();
    std::future::poll_fn(|cx| loop {
        match body.as_mut().poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Ok(data) = frame.into_data() {
                    out.extend_from_slice(&data);
                }
            }
            Poll::Ready(_) => return Poll::Ready(()),
            Poll::Pending => return Poll::Pending,
        }
    })
    .await;
    out
}

fn free_addr() -> std::net::SocketAddr {
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("ephemeral")
        .local_addr()
        .expect("addr")
}

#[tokio::test]
async fn h2c_preface_serves_plain_http2_and_unary_grpc() {
    let addr = free_addr();
    let cancellation = orion_contracts::CancellationToken::new();
    let app = AppBuilder::new()
        .with_mode(StartMode::Serve)
        .with_bind(BindAddress::Tcp(addr))
        .with_invoker(Arc::new(EchoInvoker))
        .with_cancellation(cancellation.clone())
        .build()
        .expect("build");
    let server = tokio::spawn(async move { app.run().await });
    for _ in 0..100 {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }

    let tcp = tokio::net::TcpStream::connect(addr).await.expect("connect h2c");
    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TestExecutor, TestIo(tcp))
            .await
            .expect("h2c handshake");
    tokio::spawn(conn);

    let request = hyper::Request::builder()
        .method("GET")
        .uri("/hello")
        .body(OwnedBody::new(Vec::new()))
        .expect("request builds");
    let response = sender.send_request(request).await.expect("h2 GET answered");
    assert_eq!(response.status(), hyper::StatusCode::OK, "plain h2 request succeeds");
    assert_eq!(collect(response.into_body()).await, b"hello-h2", "h2 payload round-trips");

    let framed = [0u8, 0, 0, 0, 4, b'p', b'i', b'n', b'g'];
    let request = hyper::Request::builder()
        .method("POST")
        .uri("/svc.Echo/Ping")
        .header("content-type", "application/grpc")
        .body(OwnedBody::new(framed.to_vec()))
        .expect("grpc request builds");
    let response = sender.send_request(request).await.expect("grpc answered");
    assert_eq!(response.status(), hyper::StatusCode::OK, "grpc unary succeeds over h2c");
    assert_eq!(
        response.headers().get("content-type").and_then(|v| v.to_str().ok()),
        Some("application/grpc"),
        "grpc content type on the wire"
    );
    assert_eq!(
        response.headers().get("grpc-status").and_then(|v| v.to_str().ok()),
        Some("0"),
        "grpc status trailer present"
    );
    assert_eq!(collect(response.into_body()).await, framed, "grpc frame echoes over h2c");

    let mut raw = tokio::net::TcpStream::connect(addr).await.expect("connect http1");
    raw.write_all(b"GET /hello HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .expect("write http1");
    let mut buf = Vec::new();
    tokio::time::timeout(std::time::Duration::from_secs(3), raw.read_to_end(&mut buf))
        .await
        .expect("http1 completes")
        .expect("read http1");
    assert!(
        String::from_utf8_lossy(&buf).contains("hello-h2"),
        "http1 path intact beside h2c: {}",
        String::from_utf8_lossy(&buf)
    );

    cancellation.cancel();
    server.await.expect("server task").expect("run completes");
}

#[derive(Debug)]
struct VecSink {
    lines: Arc<std::sync::Mutex<Vec<String>>>,
}

impl LogSink for VecSink {
    fn emit(&self, line: &str) {
        self.lines.lock().expect("sink lock").push(String::from(line));
    }
}

#[tokio::test]
async fn h2c_requests_emit_access_log_like_the_socket_path() {
    let lines = Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink: Arc<dyn LogSink> = Arc::new(VecSink { lines: Arc::clone(&lines) });
    let addr = free_addr();
    let cancellation = orion_contracts::CancellationToken::new();
    let app = AppBuilder::new()
        .with_mode(StartMode::Serve)
        .with_bind(BindAddress::Tcp(addr))
        .with_invoker(Arc::new(EchoInvoker))
        .with_access_log(sink, AccessLogMode::All)
        .with_cancellation(cancellation.clone())
        .build()
        .expect("build");
    let server = tokio::spawn(async move { app.run().await });
    for _ in 0..100 {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }

    let tcp = tokio::net::TcpStream::connect(addr).await.expect("connect h2c");
    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TestExecutor, TestIo(tcp))
            .await
            .expect("h2c handshake");
    tokio::spawn(conn);
    let request = hyper::Request::builder()
        .method("GET")
        .uri("/hello")
        .body(OwnedBody::new(Vec::new()))
        .expect("request builds");
    let response = sender.send_request(request).await.expect("h2 GET answered");
    assert_eq!(response.status(), hyper::StatusCode::OK);
    let _ = collect(response.into_body()).await;

    let mut logged = false;
    for _ in 0..100 {
        if lines.lock().expect("sink lock").iter().any(|line| line.contains("/hello")) {
            logged = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(logged, "access log recorded the h2c request: {:?}", lines.lock().expect("sink lock"));

    cancellation.cancel();
    server.await.expect("server task").expect("run completes");
}

#[tokio::test]
async fn h2c_body_over_the_cap_is_rejected_before_dispatch() {
    let addr = free_addr();
    let cancellation = orion_contracts::CancellationToken::new();
    let app = AppBuilder::new()
        .with_mode(StartMode::Serve)
        .with_bind(BindAddress::Tcp(addr))
        .with_invoker(Arc::new(EchoInvoker))
        .with_cancellation(cancellation.clone())
        .build()
        .expect("build");
    let server = tokio::spawn(async move { app.run().await });
    for _ in 0..100 {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }

    let tcp = tokio::net::TcpStream::connect(addr).await.expect("connect h2c");
    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TestExecutor, TestIo(tcp))
            .await
            .expect("h2c handshake");
    tokio::spawn(conn);
    let request = hyper::Request::builder()
        .method("POST")
        .uri("/hello")
        .body(OwnedBody::new(vec![b'x'; 70_000]))
        .expect("request builds");
    let response = sender.send_request(request).await.expect("oversized answered");
    assert_eq!(
        response.status(),
        hyper::StatusCode::PAYLOAD_TOO_LARGE,
        "body over the 64 KiB cap is rejected before dispatch with 413"
    );

    cancellation.cancel();
    server.await.expect("server task").expect("run completes");
}

#[tokio::test]
async fn h2c_honors_route_max_bytes_over_default_64kib() {
    let addr = free_addr();
    let cancellation = orion_contracts::CancellationToken::new();
    let table = orion_server::RouteTable::new()
        .group("bulk", orion_server::RoutePolicy::new().with_max_bytes(80_000))
        .route("/hello", "bulk");
    let app = AppBuilder::new()
        .with_mode(StartMode::Serve)
        .with_bind(BindAddress::Tcp(addr))
        .with_invoker(Arc::new(EchoInvoker))
        .with_pipeline_factory(Arc::new(move || {
            orion_server::Pipeline::new().with_route_table(table.clone())
        }))
        .with_cancellation(cancellation.clone())
        .build()
        .expect("build");
    let server = tokio::spawn(async move { app.run().await });
    for _ in 0..100 {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }

    let tcp = tokio::net::TcpStream::connect(addr).await.expect("connect h2c");
    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TestExecutor, TestIo(tcp))
            .await
            .expect("h2c handshake");
    tokio::spawn(conn);

    let ok_req = hyper::Request::builder()
        .method("POST")
        .uri("/hello")
        .body(OwnedBody::new(vec![b'y'; 70_000]))
        .expect("ok req");
    assert_eq!(sender.send_request(ok_req).await.expect("ok").status(), hyper::StatusCode::OK);

    let too_big = hyper::Request::builder()
        .method("POST")
        .uri("/hello")
        .body(OwnedBody::new(vec![b'z'; 90_000]))
        .expect("oversized req");
    assert_eq!(
        sender.send_request(too_big).await.expect("413").status(),
        hyper::StatusCode::PAYLOAD_TOO_LARGE
    );

    cancellation.cancel();
    server.await.expect("server task").expect("run completes");
}

#[tokio::test]
async fn h2c_preserves_multiple_set_cookies_and_rfc_204_no_content() {
    struct CookieAnd204Invoker;
    impl OperationInvoker for CookieAnd204Invoker {
        fn invoke<'a>(
            &'a self,
            _ctx: &'a CallContext,
            call: OperationCall,
        ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
            Box::pin(async move {
                if call.operation.starts_with("DELETE ") {
                    return Ok(OperationOutput {
                        status: 204,
                        payload: b"ignored".to_vec(),
                        metadata: BTreeMap::from([
                            (String::from("content-type"), String::from("application/json")),
                            (String::from("content-length"), String::from("7")),
                        ]),
                    });
                }
                let mut metadata = BTreeMap::new();
                orion_server::append_set_cookie(&mut metadata, "sid=h2-1; Path=/; HttpOnly");
                orion_server::append_set_cookie(&mut metadata, "csrf=h2-2; Path=/; SameSite=Lax");
                Ok(OperationOutput {
                    status: 201,
                    payload: b"created".to_vec(),
                    metadata,
                })
            })
        }
    }

    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    drop(listener);
    let cancellation = orion_contracts::CancellationToken::new();
    let app = AppBuilder::new()
        .with_mode(StartMode::Serve)
        .with_bind(BindAddress::Tcp(addr))
        .with_invoker(Arc::new(CookieAnd204Invoker))
        .with_cancellation(cancellation.clone())
        .build()
        .expect("build");
    let server = tokio::spawn(async move { app.run().await });
    for _ in 0..100 {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }

    let tcp = tokio::net::TcpStream::connect(addr).await.expect("connect h2c");
    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TestExecutor, TestIo(tcp))
            .await
            .expect("h2c handshake");
    tokio::spawn(conn);

    let post_req = hyper::Request::builder()
        .method("POST")
        .uri("/cookies")
        .body(OwnedBody::new(Vec::new()))
        .expect("post");
    let post_resp = sender.send_request(post_req).await.expect("post resp");
    assert_eq!(post_resp.status(), hyper::StatusCode::CREATED);
    let cookies: Vec<&str> = post_resp
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    assert_eq!(cookies, vec!["sid=h2-1; Path=/; HttpOnly", "csrf=h2-2; Path=/; SameSite=Lax"]);

    let del_req = hyper::Request::builder()
        .method("DELETE")
        .uri("/cookies")
        .body(OwnedBody::new(Vec::new()))
        .expect("del");
    let del_resp = sender.send_request(del_req).await.expect("del resp");
    assert_eq!(del_resp.status(), hyper::StatusCode::NO_CONTENT);
    assert!(del_resp.headers().get("content-type").is_none());
    assert!(del_resp.headers().get("content-length").is_none());
    let mut del_body = del_resp.into_body();
    let mut del_bytes = Vec::new();
    while let Some(item) = std::future::poll_fn(|cx| Pin::new(&mut del_body).poll_frame(cx)).await {
        if let Some(chunk) = item.expect("frame").data_ref() {
            del_bytes.extend_from_slice(chunk);
        }
    }
    assert!(del_bytes.is_empty(), "204 response must carry empty body");

    cancellation.cancel();
    let _ = server.await;
}
