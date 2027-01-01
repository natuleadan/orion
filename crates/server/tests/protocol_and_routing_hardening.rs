//! Behavioral integration coverage for h2c cookie/access-log, HEAD Content-Length parity,
//! CSV formula sanitization, composable `ValueTransformer` chains, version prefix discipline,
//! multipart extension validation, and MCP resource/prompt/tool-handler parity.

#[cfg(feature = "h2c")]
use std::collections::VecDeque;
#[cfg(feature = "h2c")]
use std::convert::Infallible;
#[cfg(feature = "h2c")]
use std::pin::Pin;
#[cfg(feature = "h2c")]
use std::sync::{Arc, Mutex};
#[cfg(feature = "h2c")]
use std::task::{Context, Poll};

#[cfg(feature = "h2c")]
use http_body::{Body, Frame};
#[cfg(feature = "h2c")]
use hyper::body::Bytes;
#[cfg(feature = "h2c")]
use hyper::rt::{Executor, Read, ReadBufCursor, Write};
#[cfg(feature = "h2c")]
use std::collections::BTreeMap;
#[cfg(feature = "h2c")]
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

#[cfg(feature = "h2c")]
use orion_contracts::{
    AccessLogMode, BoxFuture, CallContext, CancellationToken, DomainError, LogSink,
    OperationCall, OperationInvoker, OperationOutput,
};
#[cfg(feature = "h2c")]
use orion_mux::mux::{HttpAdapterResponse, HttpProtocolAdapter, MatchPriority};
#[cfg(feature = "h2c")]
use orion_mux::ProtocolMux; use orion_server::{AppBuilder, BindAddress, ConnectionAdmission, StartMode};

use orion_transport_rest::{
    ApiVersion, MultipartFields, MultipartPart, ValueTransform, RestError, VersionStrategy, parse_bool,
    parse_int, trim,
};

#[cfg(feature = "mcp")]
use orion_adapters::{McpAdapter, McpOriginGuard, McpPrompt, McpResource, ToolAccess, ToolPolicy};

#[cfg(feature = "h2c")]
#[derive(Debug, Default)]
struct MemoryLogSink(Arc<Mutex<Vec<String>>>);

#[cfg(feature = "h2c")]
impl LogSink for MemoryLogSink {
    fn emit(&self, line: &str) {
        self.0.lock().expect("log lock").push(String::from(line));
    }
}

#[cfg(feature = "h2c")]
#[derive(Debug, Default)]
struct HoldInvoker {
    hold_started: Option<Arc<tokio::sync::Notify>>,
    hold_release: Option<Arc<tokio::sync::Notify>>,
}

#[cfg(feature = "h2c")]
impl OperationInvoker for HoldInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        let hold = call.operation.contains("hold");
        let started = self.hold_started.clone();
        let release = self.hold_release.clone();
        Box::pin(async move {
            if hold
                && let (Some(s), Some(r)) = (started, release)
            {
                s.notify_one();
                r.notified().await;
            }
            Ok(OperationOutput {
                status: 200,
                payload: b"h2-ok".to_vec(),
                metadata: BTreeMap::from([(String::from("content-type"), String::from("text/plain"))]),
            })
        })
    }
}

#[cfg(feature = "h2c")]
#[derive(Debug)]
struct OrdersAndCookiesAdapter(Arc<Mutex<Option<String>>>);

#[cfg(feature = "h2c")]
impl HttpProtocolAdapter for OrdersAndCookiesAdapter {
    fn name(&self) -> &'static str {
        "orders-and-cookies"
    }

    fn matches_http(&self, method: &str, path: &str, _upgrade: Option<&str>) -> MatchPriority {
        if method == "GET" && (path == "/orders" || path == "/cookies") {
            MatchPriority::Dedicated
        } else {
            MatchPriority::NoMatch
        }
    }

    fn routes_metadata(&self) -> &'static [(&'static str, &'static str)] {
        &[("GET", "/orders"), ("GET", "/cookies")]
    }

    fn handle_http(
        &self,
        method: &str,
        path: &str,
        _body: &[u8],
        headers: &BTreeMap<String, String>,
        _invoker: Option<&dyn OperationInvoker>,
    ) -> Option<Result<HttpAdapterResponse, DomainError>> {
        if method == "GET" && path == "/orders" {
            Some(Ok(HttpAdapterResponse {
                status: 200,
                body: b"order-payload".to_vec(),
                headers: BTreeMap::from([(String::from("content-type"), String::from("text/plain"))]),
            }))
        } else if method == "GET" && path == "/cookies" {
            *self.0.lock().expect("cookie lock") = headers.get("cookie").cloned();
            Some(Ok(HttpAdapterResponse {
                status: 200,
                body: b"cookie-ok".to_vec(),
                headers: BTreeMap::from([(String::from("content-type"), String::from("text/plain"))]),
            }))
        } else {
            None
        }
    }
}

#[cfg(feature = "h2c")]
#[derive(Clone, Default)]
struct TestExecutor;

#[cfg(feature = "h2c")]
impl<Fut> Executor<Fut> for TestExecutor
where
    Fut: std::future::Future + Send + 'static,
    Fut::Output: Send + 'static,
{
    fn execute(&self, future: Fut) {
        tokio::spawn(future);
    }
}

#[cfg(feature = "h2c")]
struct TestIo<T>(T);

#[cfg(feature = "h2c")]
impl<T: AsyncRead + Unpin> Read for TestIo<T> {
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
                let n = read_buf.filled().len();
                buf.put_slice(&tmp[..n]);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

#[cfg(feature = "h2c")]
impl<T: AsyncWrite + Unpin> Write for TestIo<T> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<Result<usize, std::io::Error>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

#[cfg(feature = "h2c")]
struct OwnedBody(VecDeque<Bytes>);

#[cfg(feature = "h2c")]
impl Body for OwnedBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        Poll::Ready(self.0.pop_front().map(|chunk| Ok(Frame::data(chunk))))
    }
}

#[cfg(feature = "h2c")]
async fn collect<B: Body<Data = Bytes> + Unpin>(body: B) -> Vec<u8> {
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

#[cfg(feature = "h2c")]
async fn assert_h2c_head_and_405(sender: &mut hyper::client::conn::http2::SendRequest<OwnedBody>) {
    for uri in ["/orders", "/orders?page=2"] {
        let req = hyper::Request::builder()
            .method("HEAD")
            .uri(uri)
            .body(OwnedBody(VecDeque::new()))
            .expect("head h2");
        let res = sender.send_request(req).await.expect("head h2 res");
        assert_eq!(res.status(), hyper::StatusCode::OK, "uri={uri}");
        assert_eq!(res.headers().get("content-length").and_then(|v| v.to_str().ok()), Some("13"), "uri={uri}");
        assert_eq!(collect(res.into_body()).await, Vec::<u8>::new(), "uri={uri}");
    }
    let del_q = hyper::Request::builder()
        .method("DELETE")
        .uri("/orders?page=2")
        .body(OwnedBody(VecDeque::new()))
        .expect("delete q");
    let del_q_res = sender.send_request(del_q).await.expect("delete q res");
    assert_eq!(del_q_res.status(), hyper::StatusCode::METHOD_NOT_ALLOWED, "DELETE /orders?page=2 must yield 405");
    let allow = del_q_res.headers().get("allow").and_then(|v| v.to_str().ok()).unwrap_or("");
    assert!(allow.contains("GET"), "allow={allow}");
}

#[cfg(feature = "h2c")]
async fn assert_http1_head_parity(addr: std::net::SocketAddr) {
    let mut raw = tokio::net::TcpStream::connect(addr).await.expect("http1 head connect");
    raw.write_all(b"HEAD /orders HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .expect("write head");
    let mut head_wire = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        raw.read_to_end(&mut head_wire),
    )
    .await
    .expect("http1 head response deadline")
    .expect("http1 head response read");
    let head_wire = String::from_utf8_lossy(&head_wire);
    assert!(head_wire.starts_with("HTTP/1.1 200 OK"), "{head_wire}");
    let cl_count = head_wire.lines().filter(|l| l.to_ascii_lowercase().starts_with("content-length:")).count();
    assert_eq!(cl_count, 1, "single content-length line expected: {head_wire}");
    assert!(head_wire.to_ascii_lowercase().contains("content-length: 13"), "{head_wire}");
    assert!(head_wire.ends_with("\r\n\r\n"), "HEAD must emit zero body bytes: {head_wire}");
}

#[cfg(feature = "h2c")]
#[tokio::test]
async fn h2c_cookie_folding_pre_dispatch_access_log_and_head_content_length() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("ephemeral");
    let addr = listener.local_addr().expect("addr");
    drop(listener);

    let logs = Arc::new(Mutex::new(Vec::new()));
    let cookie_seen = Arc::new(Mutex::new(None));
    let hold_started = Arc::new(tokio::sync::Notify::new());
    let hold_release = Arc::new(tokio::sync::Notify::new());
    let mut mux = ProtocolMux::new();
    mux.register_http(Box::new(OrdersAndCookiesAdapter(Arc::clone(&cookie_seen))));
    let cancel = CancellationToken::new();
    let app = AppBuilder::new()
        .with_mode(StartMode::Serve)
        .with_bind(BindAddress::Tcp(addr))
        .with_mux(mux)
        .with_invoker(Arc::new(HoldInvoker {
            hold_started: Some(Arc::clone(&hold_started)),
            hold_release: Some(Arc::clone(&hold_release)),
        }))
        .with_pipeline_factory(Arc::new(|| orion_server::Pipeline::new().with_max_body_bytes(8)))
        .with_admission(ConnectionAdmission::new(8, 1))
        .with_access_log(Arc::new(MemoryLogSink(Arc::clone(&logs))), AccessLogMode::All)
        .with_cancellation(cancel.clone())
        .build()
        .expect("build");
    let server = tokio::spawn(async move { app.run().await });
    for _ in 0..80 {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
    }

    let tcp = tokio::net::TcpStream::connect(addr).await.expect("h2c connect");
    let (mut sender, conn) = hyper::client::conn::http2::handshake(TestExecutor, TestIo(tcp)).await.expect("handshake");
    tokio::spawn(conn);

    // 1. Multiple HTTP/2 cookie headers fold with "; " (RFC 9113).
    let req = hyper::Request::builder()
        .method("GET")
        .uri("/cookies")
        .header("cookie", "a=1")
        .header("cookie", "b=2")
        .body(OwnedBody(VecDeque::new()))
        .expect("cookie req");
    let res = sender.send_request(req).await.expect("cookie response");
    assert_eq!(res.status(), hyper::StatusCode::OK);
    assert_eq!(cookie_seen.lock().expect("lock").as_deref(), Some("a=1; b=2"));

    // 2. Pre-dispatch 413 body cap and 422 sanitization failure emit access_log lines over h2c.
    let big = hyper::Request::builder()
        .method("POST")
        .uri("/too-big")
        .body(OwnedBody(VecDeque::from([Bytes::from_static(b"0123456789abcdef")])))
        .expect("big req");
    assert_eq!(sender.send_request(big).await.expect("413 res").status(), hyper::StatusCode::PAYLOAD_TOO_LARGE);

    // The HTTP client builder rejects non-visible header values, so send the hostile
    // bidi header over a raw HTTP/1.1 connection to exercise server-side sanitization.
    let mut raw_bad = tokio::net::TcpStream::connect(addr).await.expect("http1 bad-hdr connect");
    raw_bad
        .write_all(b"GET /bad-hdr HTTP/1.1\r\nHost: localhost\r\nx-evil: a\xe2\x80\xaeb\r\nConnection: close\r\n\r\n")
        .await
        .expect("write bad hdr");
    let mut bad_wire = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        raw_bad.read_to_end(&mut bad_wire),
    )
    .await
    .expect("bad-hdr response deadline")
    .expect("bad-hdr response read");
    let bad_wire = String::from_utf8_lossy(&bad_wire);
    assert!(bad_wire.starts_with("HTTP/1.1 422"), "expected 422, got: {bad_wire}");

    // 3. HEAD fallback preserves GET Content-Length over both h2c and HTTP/1.1 without body bytes.
    assert_h2c_head_and_405(&mut sender).await;
    assert_http1_head_parity(addr).await;

    let mut held_sender = sender.clone();
    let held_fut = tokio::spawn(async move {
        let req = hyper::Request::builder()
            .method("GET")
            .uri("/hold")
            .body(OwnedBody(VecDeque::new()))
            .expect("hold req");
        held_sender.send_request(req).await
    });
    hold_started.notified().await;
    let overflow = hyper::Request::builder()
        .method("GET")
        .uri("/overflow")
        .body(OwnedBody(VecDeque::new()))
        .expect("overflow req");
    assert_eq!(sender.send_request(overflow).await.expect("503 res").status(), hyper::StatusCode::SERVICE_UNAVAILABLE);
    hold_release.notify_one();
    assert_eq!(held_fut.await.expect("join hold").expect("hold res").status(), hyper::StatusCode::OK);

    let captured = logs.lock().expect("logs lock").clone();
    assert!(captured.iter().any(|line| line.contains("status=503")), "logs={captured:?}");
    assert!(captured.iter().any(|line| line.contains("status=413") && line.contains("H2C_BODY_TOO_LARGE")), "logs={captured:?}");
    assert!(captured.iter().any(|line| line.contains("status=422") && line.contains("SEC_BIDI_FORBIDDEN")), "logs={captured:?}");

    cancel.cancel();
    let _ = server.await;
}

#[test]
fn csv_codec_param_pipes_version_prefix_and_multipart_extensions() {
    let csv = orion_codec::select_content_codec("text/csv").expect("csv codec");
    let encoded = (csv.encode)(&orion_codec::CodecValue::Csv(vec![
        vec![String::from("=1+1"), String::from("+cmd"), String::from("a,b")],
    ]));
    assert_eq!(String::from_utf8(encoded).expect("utf8"), "'=1+1,'+cmd,\"a,b\"");
    assert_eq!(orion_codec::sanitize_csv_cell("-2"), "'-2");

    let chain = trim::<&str>()
        .and_then(|s| parse_int::<&str>().apply(&s))
        .and_then(|n| if n > 0 { Ok(n) } else { Err(RestError::BadRequest("must be positive")) });
    assert_eq!(chain.apply("  17 "), Ok(17));
    assert_eq!(chain.apply(" 0 "), Err(RestError::BadRequest("must be positive")));
    assert_eq!(parse_bool::<&str>().parse("TrUe"), Ok(true));

    assert_eq!(VersionStrategy::from_path("/orders/2"), None);
    assert_eq!(VersionStrategy::from_path("/v01/orders"), None);
    assert_eq!(VersionStrategy::from_path("/v2/orders/2"), Some(ApiVersion::new(2)));
    assert_eq!(VersionStrategy::resolve(Some("2"), "/orders/9", None), Some(ApiVersion::new(2)));

    let ok_form = MultipartFields::from_parts(vec![MultipartPart {
        name: String::from("doc"),
        filename: Some(String::from("report.pdf")),
        content_type: None,
        bytes: b"pdf".to_vec(),
    }]);
    assert!(ok_form.validate_extensions(&["pdf", ".png"]).is_ok());
    assert_eq!(ok_form.validate_extensions(&["txt"]), Err(RestError::UnsupportedMediaType));
    let tar_form = MultipartFields::from_parts(vec![MultipartPart {
        name: String::from("archive"),
        filename: Some(String::from("bundle.tar.gz")),
        content_type: None,
        bytes: Vec::new(),
    }]);
    assert!(tar_form.validate_extensions(&["tar.gz"]).is_ok());
    for hostile in ["dir/file.pdf", ".pdf", "a\u{202e}b.pdf"] {
        let bad_form = MultipartFields::from_parts(vec![MultipartPart {
            name: String::from("doc"),
            filename: Some(String::from(hostile)),
            content_type: None,
            bytes: Vec::new(),
        }]);
        assert_eq!(bad_form.validate_extensions(&["pdf"]), Err(RestError::BadRequest("unsafe multipart filename")));
    }
}

#[cfg(feature = "mcp")]
#[test]
fn mcp_adapter_serves_resources_prompts_and_per_tool_closures() {
    let adapter = McpAdapter::new(McpOriginGuard::new(["https://app.example.com"]))
        .with_resource(McpResource {
            uri: String::from("orion://schema/orders"),
            name: String::from("orders"),
            mime_type: Some(String::from("application/json")),
        })
        .with_prompt(McpPrompt {
            name: String::from("summarize"),
            description: String::from("Summarize records"),
        })
        .with_tool_fn(
            "list_orders",
            ToolPolicy::new(None::<&str>, ToolAccess::ReadOnly, 4_096).with_readonly_tool(),
            |_args| Ok(orion_codec::JsonValue::Integer(7)),
        )
        .with_tool_fn(
            "add",
            ToolPolicy::new(None::<&str>, ToolAccess::ReadWrite, 4_096),
            |args| {
                let n = match args {
                    orion_codec::JsonValue::Object(obj) => match obj.get("n") {
                        Some(orion_codec::JsonValue::Integer(val)) => *val,
                        _ => 0,
                    },
                    _ => 0,
                };
                Ok(orion_codec::JsonValue::Integer(n + 1))
            },
        );
    let headers = std::collections::BTreeMap::from([
        (String::from("host"), String::from("localhost")),
        (String::from("origin"), String::from("https://app.example.com")),
    ]);

    let init = adapter.handle(br#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#, &headers).expect("init");
    let init_text = String::from_utf8(init.body).expect("utf8");
    assert!(init_text.contains("\"resources\""), "{init_text}");
    assert!(init_text.contains("\"prompts\""), "{init_text}");

    let res = adapter.handle(br#"{"jsonrpc":"2.0","id":2,"method":"resources/list"}"#, &headers).expect("res");
    let res_text = String::from_utf8(res.body).expect("utf8");
    assert!(res_text.contains("orion://schema/orders"), "{res_text}");

    let prompts = adapter.handle(br#"{"jsonrpc":"2.0","id":3,"method":"prompts/list"}"#, &headers).expect("prompts");
    let prompts_text = String::from_utf8(prompts.body).expect("utf8");
    assert!(prompts_text.contains("summarize"), "{prompts_text}");

    let call = adapter
        .handle(br#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"add","arguments":{"n":41}}}"#, &headers)
        .expect("call");
    let call_text = String::from_utf8(call.body).expect("utf8");
    assert!(call_text.contains("42"), "{call_text}");

    let ro = adapter
        .handle(br#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"list_orders","arguments":{}}}"#, &headers)
        .expect("list_orders");
    assert!(String::from_utf8(ro.body).expect("utf8").contains('7'));
}
