//! Opt-in gzip response compression negotiated over real sockets.

use std::collections::BTreeMap;
use std::sync::Arc;

use orion_contracts::{
    BoxFuture, CallContext, DomainError, OperationCall, OperationInvoker, OperationOutput,
};
use orion_server::{AppBuilder, BindAddress, StartMode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Debug)]
struct SizedInvoker;

impl OperationInvoker for SizedInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            let payload = if call.operation.contains("/big") {
                vec![b'a'; 600]
            } else {
                b"tiny".to_vec()
            };
            let status = if call.operation.contains("error") { 500 } else { 200 };
            Ok(OperationOutput {
                status,
                payload,
                metadata: BTreeMap::from([(
                    String::from("content-type"),
                    String::from("application/json"),
                )]),
            })
        })
    }
}

fn free_addr() -> std::net::SocketAddr {
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("ephemeral")
        .local_addr()
        .expect("addr")
}

async fn request(addr: std::net::SocketAddr, path: &str, accept_encoding: Option<&str>) -> Vec<u8> {
    let mut stream = tokio::net::TcpStream::connect(addr)
        .await
        .expect("connect");
    let accept = match accept_encoding {
        Some(value) => format!("Accept-Encoding: {value}\r\n"),
        None => String::new(),
    };
    let raw = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n{accept}Connection: close\r\n\r\n");
    stream.write_all(raw.as_bytes()).await.expect("write");
    let mut buf = Vec::new();
    tokio::time::timeout(std::time::Duration::from_secs(3), stream.read_to_end(&mut buf))
        .await
        .expect("response completes")
        .expect("read");
    buf
}

fn split_head_body(raw: &[u8]) -> (String, Vec<u8>) {
    let marker = b"\r\n\r\n";
    let position = raw
        .windows(marker.len())
        .position(|window| window == marker)
        .expect("head separator");
    (
        String::from_utf8_lossy(&raw[..position]).to_lowercase(),
        raw[position + marker.len()..].to_vec(),
    )
}

async fn wait_until_connectable(addr: std::net::SocketAddr) {
    for _ in 0..100 {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    panic!("listener never accepted");
}

#[tokio::test]
async fn gzip_negotiated_only_when_enabled_accepted_and_worthwhile() {
    let addr = free_addr();
    let cancellation = orion_contracts::CancellationToken::new();
    let app = AppBuilder::new()
        .with_mode(StartMode::Serve)
        .with_bind(BindAddress::Tcp(addr))
        .with_invoker(Arc::new(SizedInvoker))
        .with_response_compression()
        .with_cancellation(cancellation.clone())
        .build()
        .expect("build enabled app");
    let server = tokio::spawn(async move { app.run().await });
    wait_until_connectable(addr).await;

    let (head, body) = split_head_body(&request(addr, "/big", Some("gzip")).await);
    assert!(head.contains("content-encoding: gzip"), "gzip negotiated: {head}");
    assert!(head.contains("vary: accept-encoding"), "vary emitted on negotiated 2xx: {head}");
    assert_eq!(&body[..2], &[0x1f, 0x8b], "body is a gzip stream");
    let inflated = orion_codec::gzip_decompress_bounded(&body, 4096).expect("gzip inflates");
    assert_eq!(inflated, vec![b'a'; 600], "inflated body round-trips");

    let (head, body) = split_head_body(&request(addr, "/big", Some("gzip;q=0")).await);
    assert!(!head.contains("content-encoding"), "gzip;q=0 must not compress: {head}");
    assert_eq!(body, vec![b'a'; 600], "identity body when gzip;q=0");

    let (head, body) = split_head_body(&request(addr, "/big", Some("xgzip")).await);
    assert!(!head.contains("content-encoding"), "xgzip must not match substring: {head}");
    assert_eq!(body, vec![b'a'; 600], "identity body for xgzip");

    let (head, body) = split_head_body(&request(addr, "/big", None).await);
    assert!(!head.contains("content-encoding"), "no negotiation without accept-encoding: {head}");
    assert_eq!(body, vec![b'a'; 600], "identity body without accept-encoding");

    let (head, body) = split_head_body(&request(addr, "/big-error", Some("gzip")).await);
    assert!(!head.contains("content-encoding"), "error payloads stay identity: {head}");
    assert_eq!(body, vec![b'a'; 600], "error body untouched even when worthwhile");

    let (head, body) = split_head_body(&request(addr, "/small", Some("gzip")).await);
    assert!(!head.contains("content-encoding"), "below threshold stays identity: {head}");
    assert_eq!(body, b"tiny", "small body untouched");

    cancellation.cancel();
    server.await.expect("server task").expect("run completes");
}

#[tokio::test]
async fn compression_stays_off_by_default() {
    let addr = free_addr();
    let cancellation = orion_contracts::CancellationToken::new();
    let app = AppBuilder::new()
        .with_mode(StartMode::Serve)
        .with_bind(BindAddress::Tcp(addr))
        .with_invoker(Arc::new(SizedInvoker))
        .with_cancellation(cancellation.clone())
        .build()
        .expect("build default app");
    let server = tokio::spawn(async move { app.run().await });
    wait_until_connectable(addr).await;

    let (head, body) = split_head_body(&request(addr, "/big", Some("gzip")).await);
    assert!(!head.contains("content-encoding"), "disabled by default: {head}");
    assert_eq!(body, vec![b'a'; 600], "identity body by default");

    cancellation.cancel();
    server.await.expect("server task").expect("run completes");
}
