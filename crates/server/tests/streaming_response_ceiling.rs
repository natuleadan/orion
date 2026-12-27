//! Integration tests for `O(1)` streaming `OperationCall` responses and `MaxResponseBytes` cuts.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, DomainError, OperationCall, OperationInvoker,
    OperationOutput, ResponseChunkSink, StreamedOperationHead, StreamingOperationInvoker,
};
use orion_server::{AppBuilder, BindAddress, Pipeline, StartMode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Debug, Default)]
struct DemoStreamingInvoker;

impl OperationInvoker for DemoStreamingInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            let payload = if call.operation.contains("/buffered-big") {
                vec![b'x'; 24]
            } else {
                b"ok".to_vec()
            };
            Ok(OperationOutput {
                status: 200,
                payload,
                metadata: BTreeMap::from([(String::from("content-type"), String::from("text/plain"))]),
            })
        })
    }
}

impl StreamingOperationInvoker for DemoStreamingInvoker {
    fn invoke_stream<'a>(
        &'a self,
        _ctx: &'a CallContext,
        call: OperationCall,
        sink: &'a mut dyn ResponseChunkSink,
    ) -> BoxFuture<'a, Result<StreamedOperationHead, DomainError>> {
        Box::pin(async move {
            let head = StreamedOperationHead {
                status: 200,
                metadata: BTreeMap::from([(String::from("content-type"), String::from("text/plain"))]),
            };
            sink.begin(head.clone()).await?;
            if call.operation.contains("/ok") {
                sink.write_chunk(b"hello ").await?;
                sink.write_chunk(b"stream").await?;
            } else if call.operation.contains("/over-first") {
                sink.write_chunk(b"0123456789abcdef").await?;
            } else if call.operation.contains("/over-second") {
                sink.write_chunk(b"abcde").await?;
                sink.write_chunk(b"0123456789").await?;
            }
            sink.finish().await?;
            Ok(head)
        })
    }
}

async fn send_raw(addr: SocketAddr, req: &[u8]) -> String {
    let mut tcp = tokio::net::TcpStream::connect(addr).await.expect("connect");
    tcp.write_all(req).await.expect("write");
    let mut out = Vec::new();
    let _ = tcp.read_to_end(&mut out).await;
    String::from_utf8_lossy(&out).into_owned()
}

#[tokio::test]
async fn streaming_invoker_emits_chunked_wire_and_enforces_max_response_bytes() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("ephemeral");
    let addr = listener.local_addr().expect("addr");
    drop(listener);

    let cancel = CancellationToken::new();
    let app = AppBuilder::new()
        .with_mode(StartMode::Serve)
        .with_bind(BindAddress::Tcp(addr))
        .with_streaming_invoker(Arc::new(DemoStreamingInvoker))
        .with_pipeline_factory(Arc::new(|| Pipeline::new().with_max_response_bytes(12)))
        .with_cancellation(cancel.clone())
        .build()
        .expect("build");

    let server = tokio::spawn(async move { app.run().await });
    for _ in 0..80 {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }

    let ok_wire = send_raw(addr, b"GET /ok HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await;
    assert!(ok_wire.starts_with("HTTP/1.1 200 OK"), "{ok_wire}");
    assert!(ok_wire.to_ascii_lowercase().contains("transfer-encoding: chunked"), "{ok_wire}");
    assert!(ok_wire.to_ascii_lowercase().contains("x-request-id:"), "missing correlation header: {ok_wire}");
    assert!(ok_wire.contains("6\r\nhello \r\n6\r\nstream\r\n0\r\n\r\n"), "{ok_wire}");

    let cut_first = send_raw(addr, b"GET /over-first HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await;
    assert!(cut_first.starts_with("HTTP/1.1 413 Content Too Large"), "{cut_first}");
    assert!(cut_first.contains("RESPONSE_CEILING_EXCEEDED"), "{cut_first}");

    let cut_second = send_raw(addr, b"GET /over-second HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await;
    assert!(cut_second.contains("5\r\nabcde\r\n"), "{cut_second}");
    assert!(!cut_second.contains("0123456789"), "second chunk must never hit socket: {cut_second}");
    let (_, cut_second_body) = cut_second.split_once("\r\n\r\n").expect("http head");
    assert!(!cut_second_body.contains("0\r\n\r\n"), "aborted stream must not emit clean terminator: {cut_second}");

    cancel.cancel();
    let _ = server.await;
}

#[tokio::test]
async fn buffered_invoker_enforces_pipeline_max_response_bytes() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("ephemeral");
    let addr = listener.local_addr().expect("addr");
    drop(listener);

    let cancel = CancellationToken::new();
    let app = AppBuilder::new()
        .with_mode(StartMode::Serve)
        .with_bind(BindAddress::Tcp(addr))
        .with_invoker(Arc::new(DemoStreamingInvoker))
        .with_pipeline_factory(Arc::new(|| Pipeline::new().with_max_response_bytes(12)))
        .with_cancellation(cancel.clone())
        .build()
        .expect("build");

    let server = tokio::spawn(async move { app.run().await });
    for _ in 0..80 {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }

    let ok_wire = send_raw(addr, b"GET /small HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await;
    assert!(ok_wire.starts_with("HTTP/1.1 200 OK"), "{ok_wire}");

    let big_wire = send_raw(addr, b"GET /buffered-big HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await;
    assert!(big_wire.starts_with("HTTP/1.1 413 Content Too Large"), "{big_wire}");
    assert!(big_wire.contains("RESPONSE_CEILING_EXCEEDED"), "{big_wire}");

    cancel.cancel();
    let _ = server.await;
}
