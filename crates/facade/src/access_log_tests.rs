//! Integration tests for access-log emission through `handle_connection`.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use orion_contracts::{
    AccessLogMode, CancellationToken, DomainError, LogSink, OperationCall, OperationInvoker,
    OperationOutput,
};

use crate::access_log::AccessLogRuntime;
use crate::http_dispatch::handle_connection;
use crate::http_targets::ConnectionTargets;
use crate::mux::ProtocolMux;
use crate::pipeline::Pipeline;
use crate::route_policies::RoutePolicies;

#[derive(Debug, Default)]
struct VecSink {
    lines: Arc<Mutex<Vec<String>>>,
}

impl LogSink for VecSink {
    fn emit(&self, line: &str) {
        self.lines.lock().expect("sink lock").push(String::from(line));
    }
}

#[derive(Debug)]
struct Echo;

impl OperationInvoker for Echo {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a orion_contracts::CallContext,
        call: OperationCall,
    ) -> orion_contracts::BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            Ok(OperationOutput { status: 200, payload: call.payload, metadata: BTreeMap::new() })
        })
    }
}

#[derive(Debug)]
struct Boom;

impl OperationInvoker for Boom {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a orion_contracts::CallContext,
        _call: OperationCall,
    ) -> orion_contracts::BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move { panic!("adversarial panic") })
    }
}

async fn roundtrip(
    invoker: Arc<dyn OperationInvoker>,
    runtime: AccessLogRuntime,
    request: &[u8],
) -> String {
    let (mut client, server) = tokio::io::duplex(65_536);
    let peer: std::net::SocketAddr = "1.2.3.4:5678".parse().expect("peer");
    let policies = RoutePolicies { access_log: Some(runtime), ..RoutePolicies::default() };
    let targets = ConnectionTargets {
        mux: Arc::new(ProtocolMux::new()),
        invoker,
        factory: Arc::new(Pipeline::new),
        admission: None,
        policies,
        cancellation: CancellationToken::new(),
        hooks: None,
    };
    client.write_all(request).await.expect("write request");
    handle_connection(server, peer, targets, crate::HttpTransportVersion::Http1).await;
    let mut out = Vec::new();
    tokio::time::timeout(std::time::Duration::from_secs(5), client.read_to_end(&mut out))
        .await
        .expect("no hang")
        .expect("read");
    String::from_utf8_lossy(&out).into_owned()
}

#[test]
fn access_log_emits_for_dispatched_errors_and_skips_successes() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let sink = VecSink::default();
        let lines = Arc::clone(&sink.lines);
        let access_log = AccessLogRuntime::new(Arc::new(sink), AccessLogMode::Skip2xx, 1_000);

        let ok = roundtrip(
            Arc::new(Echo),
            access_log.clone(),
            b"GET /ok HTTP/1.1\r\nHost: api.test\r\nx-request-id: req-7\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(ok.starts_with("HTTP/1.1 200"), "echo response: {ok}");
        assert!(lines.lock().expect("lines lock").is_empty(), "2xx skipped under Skip2xx");

        let failed = roundtrip(
            Arc::new(Boom),
            access_log.clone(),
            b"GET /health HTTP/1.1\r\nHost: api.test\r\nx-request-id: req-9\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(failed.starts_with("HTTP/1.1 500"), "panic response: {failed}");
        let hostile = roundtrip(
            Arc::new(Boom),
            access_log.clone(),
            b"GET /health HTTP/1.1\r\nHost: api.test\r\nx-request-id: req-9 status=999\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(hostile.starts_with("HTTP/1.1 500"), "hostile response: {hostile}");
        let lines = lines.lock().expect("lines lock");
        assert_eq!(lines.len(), 2, "error plus hostile request emitted exactly once each: {lines:?}");
        assert!(
            !lines[1].contains("status=999"),
            "forged field from request_id must not appear: {}",
            lines[1]
        );
        assert!(lines[1].contains("request_id=req-9"), "tokenized request id kept: {}", lines[1]);
        let line = &lines[0];
        assert!(line.contains("method=GET"), "{line}");
        assert!(line.contains("path=/health"), "{line}");
        assert!(line.contains("status=500"), "{line}");
        assert!(line.contains("duration_ms="), "{line}");
        assert!(line.contains("request_id=req-9"), "{line}");
    });
}
