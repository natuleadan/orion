//! Live-transport proof of URL-credential cache privacy marking.
//!
//! The query-ticket identity transport must mark responses
//! `Cache-Control: private` on every live finish path, proven
//! here against real h2c and HTTP/3 clients.

use std::collections::BTreeMap;
use std::collections::VecDeque;
use std::convert::Infallible;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use http_body::{Body, Frame};
use hyper::body::Bytes;
use hyper::rt::{Executor, Read, ReadBufCursor, Write};
use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, DomainError, OperationCall, OperationInvoker,
    OperationOutput,
};
use orion_facade::{
    AppBuilder, AuthHook, AuthIdentity, BindAddress, CredentialTransport, Pipeline, StartMode,
};
use tokio::io::{AsyncRead, AsyncWrite};

#[derive(Debug)]
struct HelloInvoker;

impl OperationInvoker for HelloInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            Ok(OperationOutput {
                status: 200,
                payload: b"hello".to_vec(),
                metadata: BTreeMap::from([(String::from("content-type"), String::from("text/plain"))]),
            })
        })
    }
}

/// Hook assigning the query-ticket transport when the peer asks
/// for it, mirroring the URL-ticket seam consumers implement.
#[derive(Debug, Default)]
struct TicketHook;

impl AuthHook for TicketHook {
    fn authenticate(&self, headers: &BTreeMap<String, String>) -> Result<Option<String>, DomainError> {
        Ok(headers.get("x-subject").cloned())
    }

    fn authenticate_identity(
        &self,
        headers: &BTreeMap<String, String>,
    ) -> Result<Option<AuthIdentity>, DomainError> {
        if headers.get("x-credential-transport").map(String::as_str) == Some("query") {
            return Ok(Some(AuthIdentity::new("ticket-user").with_transport(CredentialTransport::QueryTicket)));
        }
        Ok(self.authenticate(headers)?.map(AuthIdentity::new))
    }
}

fn ticket_factory() -> Arc<dyn Fn() -> Pipeline + Send + Sync> {
    Arc::new(|| Pipeline::new().with_auth(Box::new(TicketHook)))
}

fn free_addr() -> std::net::SocketAddr {
    std::net::TcpListener::bind("127.0.0.1:0").expect("ephemeral").local_addr().expect("addr")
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
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, mut buf: ReadBufCursor<'_>) -> Poll<std::io::Result<()>> {
        let limit = buf.remaining().min(4096);
        let mut tmp = [0_u8; 4096];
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
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

async fn collect_body<B>(body: B) -> Vec<u8>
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

#[tokio::test]
async fn h2c_finish_marks_query_ticket_responses_private() {
    let addr = free_addr();
    let cancellation = CancellationToken::new();
    let app = AppBuilder::new()
        .with_mode(StartMode::Serve)
        .with_bind(BindAddress::Tcp(addr))
        .with_pipeline_factory(ticket_factory())
        .with_invoker(Arc::new(HelloInvoker))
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
    let (mut sender, conn) = hyper::client::conn::http2::handshake(TestExecutor, TestIo(tcp)).await.expect("h2c handshake");
    tokio::spawn(conn);

    let ticketed = hyper::Request::builder()
        .method("GET")
        .uri("/hello?ticket=abc")
        .header("x-credential-transport", "query")
        .body(OwnedBody::new(Vec::new()))
        .expect("request builds");
    let response = sender.send_request(ticketed).await.expect("ticketed answered");
    assert_eq!(response.status(), hyper::StatusCode::OK);
    let cache_control = response.headers().get("cache-control").and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
    assert!(cache_control.contains("private"), "h2c query ticket marks private: {cache_control}");
    assert_eq!(collect_body(response.into_body()).await, b"hello");

    let plain = sender
        .send_request(
            hyper::Request::builder()
                .method("GET")
                .uri("/hello")
                .body(OwnedBody::new(Vec::new()))
                .expect("request builds"),
        )
        .await
        .expect("plain answered");
    let plain_cache = plain.headers().get("cache-control").and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
    assert!(!plain_cache.contains("private"), "header transport stays cacheable: {plain_cache}");
    assert_eq!(collect_body(plain.into_body()).await, b"hello");

    cancellation.cancel();
    let _ = server.await;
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

#[cfg(feature = "http3")]
#[derive(Debug)]
struct PinnedTestCertVerifier {
    expected_der: Vec<u8>,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

#[cfg(feature = "http3")]
impl rustls::client::danger::ServerCertVerifier for PinnedTestCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls_pki_types::CertificateDer<'_>,
        _intermediates: &[rustls_pki_types::CertificateDer<'_>],
        _server_name: &rustls_pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if end_entity.as_ref() == self.expected_der.as_slice() {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(rustls::CertificateError::ApplicationVerificationFailure))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

#[cfg(feature = "http3")]
fn ephemeral_server_identity() -> (Vec<u8>, Vec<u8>) {
    let dir = std::env::temp_dir().join(format!("orion-facade-h3-privacy-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos())));
    std::fs::create_dir_all(&dir).expect("ephemeral tls dir");
    let cfg = dir.join("openssl.cnf");
    std::fs::write(&cfg, "[req]\ndistinguished_name = dn\nx509_extensions = v3_ext\nprompt = no\n[dn]\nCN = localhost\n[v3_ext]\nsubjectKeyIdentifier = hash\nauthorityKeyIdentifier = keyid:always\nbasicConstraints = CA:true\nkeyUsage = digitalSignature, keyEncipherment\nsubjectAltName = DNS:localhost, IP:127.0.0.1\n").expect("openssl config");
    let key = dir.join("key.pem");
    let cert = dir.join("cert.pem");
    let output = std::process::Command::new("openssl")
        .args(["req", "-x509", "-newkey", "rsa:2048", "-keyout", key.to_str().expect("utf8"), "-out", cert.to_str().expect("utf8"), "-days", "1", "-nodes", "-config", cfg.to_str().expect("utf8")])
        .output()
        .expect("openssl must be available");
    assert!(output.status.success(), "openssl failed: {}", String::from_utf8_lossy(&output.stderr));
    let cert_pem = std::fs::read(&cert).expect("cert");
    let key_pem = std::fs::read(&key).expect("key");
    let _ = std::fs::remove_dir_all(&dir);
    (cert_pem, key_pem)
}

#[cfg(feature = "http3")]
#[tokio::test]
async fn h3_finish_marks_query_ticket_responses_private() {
    use rustls_pki_types::pem::PemObject as _;

    let (cert_pem, key_pem) = ephemeral_server_identity();
    let cert_der = rustls_pki_types::CertificateDer::from_pem_slice(&cert_pem).expect("parse cert").as_ref().to_vec();
    let addr = free_addr();
    let cancellation = CancellationToken::new();
    let app = AppBuilder::new()
        .with_mode(StartMode::Serve)
        .with_bind(BindAddress::Udp(addr))
        .with_h3_tls_pem(cert_pem, key_pem)
        .with_pipeline_factory(ticket_factory())
        .with_invoker(Arc::new(HelloInvoker))
        .with_cancellation(cancellation.clone())
        .build()
        .expect("build h3 app");
    let server = tokio::spawn(async move { app.run().await });

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(PinnedTestCertVerifier { expected_der: cert_der, provider: Arc::clone(&provider) });
    let mut client_tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    client_tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic_client_cfg = quinn::crypto::rustls::QuicClientConfig::try_from(client_tls).expect("quic client tls");
    let mut client_ep = quinn::Endpoint::client(std::net::SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 0)).expect("client endpoint");
    client_ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_client_cfg)));

    // Bounded poll: retry the handshake until the server accepts.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    let mut pair_opt = None;
    while pair_opt.is_none() {
        if let Ok(connecting) = client_ep.connect(addr, "localhost")
            && let Ok(conn) = connecting.await
            && let Ok(pair) = h3::client::new(h3_quinn::Connection::new(conn)).await
        {
            pair_opt = Some(pair);
        }
        if pair_opt.is_none() {
            assert!(std::time::Instant::now() < deadline, "h3 server never accepted");
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    }
    let (mut driver, mut send_req) = pair_opt.expect("connected pair");
    let driver_task = tokio::spawn(async move {
        let _ = core::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    let ticketed = http::Request::builder()
        .method("GET")
        .uri("https://localhost/hello?ticket=abc")
        .header("x-credential-transport", "query")
        .body(())
        .expect("request builds");
    let mut stream = send_req.send_request(ticketed).await.expect("send ticketed");
    stream.finish().await.expect("finish ticketed");
    let resp = stream.recv_response().await.expect("ticketed response");
    assert_eq!(resp.status(), http::StatusCode::OK);
    let marked = resp.headers().get("cache-control").and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
    assert!(marked.contains("private"), "h3 query ticket marks private: {marked}");

    let plain = http::Request::builder()
        .method("GET")
        .uri("https://localhost/hello")
        .body(())
        .expect("request builds");
    let mut stream = send_req.send_request(plain).await.expect("send plain");
    stream.finish().await.expect("finish plain");
    let resp = stream.recv_response().await.expect("plain response");
    let plain_cache = resp.headers().get("cache-control").and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
    assert!(!plain_cache.contains("private"), "h3 header transport stays cacheable: {plain_cache}");

    cancellation.cancel();
    client_ep.close(quinn::VarInt::from_u32(0), b"done");
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), server).await;
    driver_task.abort();
}
