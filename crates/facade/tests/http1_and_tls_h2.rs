//! Permanent integration tests for HTTP/1.1 persistent keep-alive, incoming chunked
//! decoding, TLS `AppBuilder` wiring, ALPN `h2` routing, `H2Settings`, and `GOAWAY` drain.

#![cfg(all(feature = "resilience", feature = "rest", feature = "tls", feature = "h2c"))]

use std::collections::{BTreeMap, VecDeque};
use std::convert::Infallible;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use http_body::{Body, Frame};
use hyper::body::Bytes;
use hyper::rt::{Executor, Read, ReadBufCursor, Write};
use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, DomainError, OperationCall, OperationInvoker,
    OperationOutput,
};
use orion_facade::{
    AppBuilder, BindAddress, H2Settings, ServerTimeouts, ServerTlsConfig, StartMode, TlsMinVersion,
};
use orion_transport_rest::tls_reload::connect_tls;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

#[derive(Debug)]
struct EchoInvoker;

impl OperationInvoker for EchoInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            let mut out = call.operation.into_bytes();
            out.push(b':');
            out.extend_from_slice(&call.payload);
            Ok(OperationOutput {
                status: 200,
                payload: out,
                metadata: BTreeMap::from([(
                    String::from("content-type"),
                    String::from("text/plain"),
                )]),
            })
        })
    }
}

fn ephemeral_addr() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .expect("bind ephemeral")
        .local_addr()
        .expect("addr")
}

fn read_one_http_response(stream: &mut TcpStream) -> (String, Vec<u8>) {
    let mut raw = Vec::new();
    let mut buf = [0_u8; 2_048];
    let head_end = loop {
        let n = stream.read(&mut buf).expect("read head");
        assert!(n > 0, "unexpected eof before head end");
        raw.extend_from_slice(&buf[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
    let content_len = head
        .lines()
        .find_map(|line| {
            let (name, val) = line.split_once(':')?;
            if name.trim().eq_ignore_ascii_case("content-length") {
                val.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    while raw.len() < head_end + content_len {
        let n = stream.read(&mut buf).expect("read body");
        assert!(n > 0, "unexpected eof before body complete");
        raw.extend_from_slice(&buf[..n]);
    }
    (head, raw[head_end..head_end + content_len].to_vec())
}

fn ephemeral_tls_identity() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "orion-facade-h2-tls-{}-{seq}-{stamp}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("create temp tls dir");

    let ca_key = dir.join("ca.key.pem");
    let ca_cert = dir.join("ca.cert.pem");
    let ca_cfg = dir.join("ca.cnf");
    std::fs::write(
        &ca_cfg,
        "[req]\ndistinguished_name=dn\nx509_extensions=v3_ca\nprompt=no\n[dn]\nCN=Orion Test CA\n[v3_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n",
    )
    .expect("write ca cnf");
    let ca_out = std::process::Command::new("openssl")
        .args([
            "req", "-x509", "-newkey", "rsa:2048",
            "-keyout", ca_key.to_str().expect("utf8"),
            "-out", ca_cert.to_str().expect("utf8"),
            "-days", "1", "-nodes", "-config", ca_cfg.to_str().expect("utf8"),
        ])
        .output()
        .expect("run openssl ca");
    assert!(ca_out.status.success(), "openssl ca failed: {}", String::from_utf8_lossy(&ca_out.stderr));

    let srv_key = dir.join("srv.key.pem");
    let srv_csr = dir.join("srv.csr.pem");
    let srv_cert = dir.join("srv.cert.pem");
    let srv_cfg = dir.join("srv.cnf");
    std::fs::write(
        &srv_cfg,
        "[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=localhost\n[v3_srv]\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n",
    )
    .expect("write srv cnf");
    let csr_out = std::process::Command::new("openssl")
        .args([
            "req", "-new", "-newkey", "rsa:2048", "-nodes",
            "-keyout", srv_key.to_str().expect("utf8"),
            "-out", srv_csr.to_str().expect("utf8"),
            "-config", srv_cfg.to_str().expect("utf8"),
        ])
        .output()
        .expect("run openssl csr");
    assert!(csr_out.status.success(), "openssl csr failed: {}", String::from_utf8_lossy(&csr_out.stderr));

    let sign_out = std::process::Command::new("openssl")
        .args([
            "x509", "-req", "-in", srv_csr.to_str().expect("utf8"),
            "-CA", ca_cert.to_str().expect("utf8"),
            "-CAkey", ca_key.to_str().expect("utf8"),
            "-CAcreateserial", "-out", srv_cert.to_str().expect("utf8"),
            "-days", "1", "-extensions", "v3_srv", "-extfile", srv_cfg.to_str().expect("utf8"),
        ])
        .output()
        .expect("run openssl sign");
    assert!(sign_out.status.success(), "openssl sign failed: {}", String::from_utf8_lossy(&sign_out.stderr));

    let ca = std::fs::read(&ca_cert).expect("read ca");
    let cert = std::fs::read(&srv_cert).expect("read cert");
    let key = std::fs::read(&srv_key).expect("read key");
    let _ = std::fs::remove_dir_all(&dir);
    (ca, cert, key)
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

impl<T: AsyncRead + Unpin> Read for TestIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: ReadBufCursor<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        let limit = buf.remaining().min(4096);
        let mut tmp = [0_u8; 4096];
        let mut read_buf = tokio::io::ReadBuf::new(&mut tmp[..limit]);
        match Pin::new(&mut self.0).poll_read(cx, &mut read_buf) {
            Poll::Ready(Ok(())) => {
                buf.put_slice(read_buf.filled());
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<T: AsyncWrite + Unpin> Write for TestIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, std::io::Error>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

struct VecBody(VecDeque<Bytes>);

impl VecBody {
    fn empty() -> Self {
        Self(VecDeque::new())
    }
}

impl Body for VecBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        Poll::Ready(self.0.pop_front().map(|chunk| Ok(Frame::data(chunk))))
    }
}

async fn collect_h2_body(mut body: hyper::body::Incoming) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(frame_res) = std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
        if let Ok(frame) = frame_res
            && let Ok(data) = frame.into_data()
        {
            out.extend_from_slice(&data);
        }
    }
    out
}

fn ready_hooks() -> (Arc<orion_runtime::HookRegistry>, Arc<std::sync::atomic::AtomicBool>) {
    use std::sync::atomic::{AtomicBool, Ordering};
    let flag = Arc::new(AtomicBool::new(false));
    let f2 = Arc::clone(&flag);
    let mut reg = orion_runtime::HookRegistry::new();
    reg.subscribe("ready", orion_runtime::LifecycleEvent::ListenerReady, move |_| {
        f2.store(true, Ordering::Release);
    });
    (Arc::new(reg), flag)
}

async fn wait_ready(flag: &std::sync::atomic::AtomicBool) {
    for _ in 0..80 {
        if flag.load(std::sync::atomic::Ordering::Acquire) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("server did not emit ListenerReady in time");
}

#[test]
fn http1_keep_alive_serves_multiple_requests_and_decodes_chunked_body_over_single_tcp() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime");
    rt.block_on(async {
        let addr = ephemeral_addr();
        let token = CancellationToken::new();
        let (hooks, ready) = ready_hooks();
        let timeouts = ServerTimeouts {
            read_header_ms: 800,
            read_body_ms: 800,
            write_chunk_ms: 800,
            request_ms: 1_500,
            idle_keepalive_ms: 140,
            shutdown_drain_ms: 200,
            ..ServerTimeouts::default()
        };
        let app = AppBuilder::new()
            .with_mode(StartMode::Serve)
            .with_bind(BindAddress::Tcp(addr))
            .with_invoker(Arc::new(EchoInvoker))
            .with_timeouts(timeouts)
            .with_hooks(hooks)
            .with_cancellation(token.clone())
            .build()
            .expect("build");
        let server = tokio::spawn(async move { app.run().await });
        wait_ready(&ready).await;

        tokio::task::spawn_blocking(move || {
            let mut stream = TcpStream::connect(addr).expect("connect");
            stream.set_read_timeout(Some(Duration::from_secs(2))).expect("timeout");

            // Request 1: chunked transfer encoding on persistent connection.
            stream
                .write_all(
                    b"POST /echo HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: ignored\r\n\r\n",
                )
                .expect("write chunked");
            let (head1, body1) = read_one_http_response(&mut stream);
            assert!(head1.starts_with("HTTP/1.1 200 OK"), "{head1}");
            assert!(head1.contains("connection: keep-alive\r\n"), "{head1}");
            assert_eq!(body1, b"POST /echo:hello world");

            // Request 2: sequential reuse over the exact same socket.
            stream
                .write_all(b"GET /second HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .expect("write second");
            let (head2, body2) = read_one_http_response(&mut stream);
            assert!(head2.starts_with("HTTP/1.1 200 OK"), "{head2}");
            assert!(head2.contains("connection: keep-alive\r\n"), "{head2}");
            assert_eq!(body2, b"GET /second:");

            // Request 3: idle keep-alive expiration closes the socket cleanly.
            std::thread::sleep(Duration::from_millis(220));
            let mut eof_buf = [0_u8; 8];
            assert_eq!(stream.read(&mut eof_buf).expect("eof read"), 0, "idle socket must close");

            // Smuggling rejection: both Transfer-Encoding and Content-Length.
            let mut smug = TcpStream::connect(addr).expect("connect smug");
            smug.set_read_timeout(Some(Duration::from_secs(2))).expect("timeout");
            smug.write_all(
                b"POST /echo HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
            )
            .expect("write smug");
            let (head_smug, body_smug) = read_one_http_response(&mut smug);
            assert!(
                head_smug.starts_with("HTTP/1.1 400") || head_smug.starts_with("HTTP/1.1 422"),
                "{head_smug}"
            );
            assert!(
                String::from_utf8_lossy(&body_smug).contains("HTTP_SMUGGLING_CONFLICT"),
                "{}",
                String::from_utf8_lossy(&body_smug)
            );

            // Oversized chunked payload returns 413 PayloadTooLarge.
            let mut over = TcpStream::connect(addr).expect("connect over");
            over.set_read_timeout(Some(Duration::from_secs(2))).expect("timeout");
            over.write_all(
                b"POST /echo HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n10001\r\n",
            )
            .expect("write over");
            let (head_over, _) = read_one_http_response(&mut over);
            assert!(head_over.starts_with("HTTP/1.1 413"), "{head_over}");
        })
        .await
        .expect("blocking client");

        token.cancel();
        server.await.expect("server join").expect("clean exit");
    });
}

#[test]
fn app_builder_tls_serves_alpn_h2_with_settings_and_graceful_goaway() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime");
    rt.block_on(async {
        let (ca, cert, key) = ephemeral_tls_identity();
        let tls_cfg = ServerTlsConfig {
            cert_chain_pem: cert,
            private_key_pem: key,
            client_ca_pem: None,
            min_tls_version: TlsMinVersion::default(), enable_early_data: false,
        };
        let addr = ephemeral_addr();
        let token = CancellationToken::new();
        let (hooks, ready) = ready_hooks();
        let settings = H2Settings::new()
            .with_max_concurrent_streams(4)
            .with_initial_stream_window_size(32_768)
            .with_initial_connection_window_size(131_072)
            .with_max_frame_size(16_384)
            .with_max_header_list_size(8_192)
            .with_keep_alive(40, 200);
        let app = AppBuilder::new()
            .with_mode(StartMode::Serve)
            .with_bind(BindAddress::Tcp(addr))
            .with_invoker(Arc::new(EchoInvoker))
            .with_tls_config(&tls_cfg)
            .expect("tls config")
            .with_h2_settings(settings)
            .with_hooks(hooks)
            .with_cancellation(token.clone())
            .build()
            .expect("build");
        let server = tokio::spawn(async move { app.run().await });
        wait_ready(&ready).await;

        // Path A: TLS + ALPN http/1.1 emits Strict-Transport-Security.
        let mut h1_tls = connect_tls(addr, "localhost", &ca, &[b"http/1.1"])
            .await
            .expect("tls h1 handshake");
        h1_tls
            .write_all(b"GET /tls-h1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .expect("write h1 tls");
        let mut h1_raw = Vec::new();
        h1_tls.read_to_end(&mut h1_raw).await.expect("read h1 tls");
        let h1_text = String::from_utf8_lossy(&h1_raw);
        assert!(h1_text.starts_with("HTTP/1.1 200 OK"), "{h1_text}");
        assert!(
            h1_text.contains("strict-transport-security:"),
            "HTTPS must emit HSTS: {h1_text}"
        );
        assert!(h1_text.ends_with("GET /tls-h1:"), "{h1_text}");

        // Path B: TLS + ALPN h2 routes to real HTTP/2 with settings and graceful GOAWAY.
        let h2_tls = connect_tls(addr, "localhost", &ca, &[b"h2"])
            .await
            .expect("tls h2 handshake");
        assert_eq!(h2_tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
        let (mut sender, conn) = hyper::client::conn::http2::handshake(TestExecutor, TestIo(h2_tls))
            .await
            .expect("h2 client handshake");
        let conn_task = tokio::spawn(conn);

        let req = hyper::Request::builder()
            .method("GET")
            .uri("https://localhost/tls-h2")
            .body(VecBody::empty())
            .expect("request");
        let resp = sender.send_request(req).await.expect("h2 response");
        assert_eq!(resp.status(), hyper::StatusCode::OK);
        assert!(
            resp.headers().contains_key("strict-transport-security"),
            "TLS h2 response must emit HSTS: {:?}",
            resp.headers()
        );
        let body = collect_h2_body(resp.into_body()).await;
        assert_eq!(body, b"GET /tls-h2:");

        // Cancel triggers GOAWAY graceful_shutdown so the client H2 connection finishes cleanly.
        token.cancel();
        let conn_res = tokio::time::timeout(Duration::from_secs(2), conn_task)
            .await
            .expect("h2 conn ends promptly after cancellation GOAWAY")
            .expect("conn join");
        assert!(conn_res.is_ok(), "GOAWAY shutdown must complete cleanly: {conn_res:?}");
        server.await.expect("server join").expect("app run");
    });
}

