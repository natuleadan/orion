//! Checks that access-log mode and deterministic sampling compose on served requests.

#![cfg(feature = "resilience")]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use orion_contracts::{
    AccessLogMode, BoxFuture, CallContext, CancellationToken, DomainError, ErrorKind, LogSink,
    OperationCall, OperationInvoker, OperationOutput,
};
use orion_server::{AppBuilder, BindAddress};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

#[derive(Default)]
struct CaptureSink {
    lines: Arc<Mutex<Vec<String>>>,
}

impl LogSink for CaptureSink {
    fn emit(&self, line: &str) {
        self.lines.lock().expect("sink lock").push(String::from(line));
    }
}

struct StatusInvoker;

impl OperationInvoker for StatusInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            if call.operation.ends_with("/fail") {
                Err(DomainError::new(ErrorKind::NotFound, "ITEM_MISSING", "missing item"))
            } else {
                Ok(OperationOutput { status: 200, payload: call.payload, metadata: BTreeMap::new() })
            }
        })
    }
}

async fn get(addr: std::net::SocketAddr, path: &str) -> Option<String> {
    let mut stream = TcpStream::connect(addr).await.ok()?;
    stream
        .write_all(format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").as_bytes())
        .await
        .expect("write request");
    let mut raw = Vec::new();
    tokio::time::timeout(std::time::Duration::from_secs(5), stream.read_to_end(&mut raw))
        .await
        .expect("no hang")
        .expect("read response");
    Some(String::from_utf8_lossy(&raw).into_owned())
}

#[tokio::test]
async fn skip2xx_combines_with_sampling_for_served_responses() {
    let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("reserve port");
    let addr = probe.local_addr().expect("addr");
    drop(probe);
    let sink = CaptureSink::default();
    let lines = Arc::clone(&sink.lines);
    let cancel = CancellationToken::new();
    let app = AppBuilder::default()
        .with_bind(BindAddress::Tcp(addr))
        .with_invoker(Arc::new(StatusInvoker))
        .with_access_log_sampled(Arc::new(sink), AccessLogMode::Skip2xx, 1)
        .with_cancellation(cancel.clone())
        .build()
        .expect("build app");
    let task = tokio::spawn(async move { app.run().await });
    let mut ready = false;
    for _ in 0..50 {
        if let Some(ok) = get(addr, "/ok").await {
            assert!(ok.starts_with("HTTP/1.1 200"), "ok response: {ok}");
            ready = true;
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(ready, "app bound loopback port");
    for _ in 0..3 {
        let ok = get(addr, "/ok").await.expect("ok response");
        assert!(ok.starts_with("HTTP/1.1 200"), "ok response: {ok}");
        let failed = get(addr, "/fail").await.expect("failed response");
        assert!(failed.starts_with("HTTP/1.1 404"), "failed response: {failed}");
    }
    cancel.cancel();
    let _ = task.await;
    let emitted = lines.lock().expect("sink lock");
    assert_eq!(emitted.len(), 1, "only the first sampled eligible error is emitted: {emitted:?}");
    assert!(emitted[0].contains("status=404"), "sampled line is the error: {}", emitted[0]);
    assert!(!emitted[0].contains("status=200"), "2xx never emitted under Skip2xx");
}
